using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Diagnostics.Etw;

namespace CoreGuard.Service.Processes;

public readonly record struct EtwProcessEvent(int ProcessId, int ParentProcessId, bool IsStart);

/// <summary>
/// Real-time Session 0 kernel ETW consumer subscribing to Microsoft-Windows-Kernel-Process
/// ProcessStart and ProcessStop events so newly spawned executables are evaluated in &lt;5ms with
/// exact ParentProcessId captured before short-lived parents exit, and shell crash loops are detected immediately.
/// Gracefully degrades on unsupported hosts so the 1s Process Enforcer continues undisturbed.
/// </summary>
public sealed class EtwProcessStartMonitor : IDisposable
{
    private const string SessionName = "CoreGuardKernelProcessSession";
    private const uint WnodeFlagTracedGuid = 0x00020000;
    private const uint EventTraceRealTimeMode = 0x00000100;
    private const uint ProcessTraceModeRealTime = 0x00000100;
    private const uint ProcessTraceModeEventRecord = 0x10000000;
    private const ulong KeywordProcess = 0x10;
    private const byte TraceLevelInformation = 4;
    private const ushort ProcessStartEventId = 1;
    private const ushort ProcessStopEventId = 2;
    private const uint EventControlCodeEnableProvider = 1;

    private static readonly Guid MicrosoftWindowsKernelProcessProvider = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");

    private static readonly ulong InvalidTraceHandleValue = Environment.Is64BitProcess ? ulong.MaxValue : uint.MaxValue;
    private static EtwProcessStartMonitor? s_activeInstance;

    private readonly ILogger<EtwProcessStartMonitor> _logger;
    private readonly Channel<EtwProcessEvent> _eventChannel = Channel.CreateBounded<EtwProcessEvent>(new BoundedChannelOptions(8192)
    {
        FullMode = BoundedChannelFullMode.DropOldest,
        SingleReader = true,
        SingleWriter = false
    });

    private ulong _sessionHandle;
    private PROCESSTRACE_HANDLE _traceHandle = new(InvalidTraceHandleValue);
    private Thread? _consumerThread;
    private int _isActive;
    private int _disposed;

    public EtwProcessStartMonitor(ILogger<EtwProcessStartMonitor> logger)
    {
        _logger = logger;
    }

    public bool IsActive => Volatile.Read(ref _isActive) == 1;
    public ChannelReader<EtwProcessEvent> ProcessEvents => _eventChannel.Reader;

    public void Start(CancellationToken stoppingToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        s_activeInstance = this;
        if (!TryStartTraceSession())
        {
            // Keep supervisor thread running so ETW can automatically recover with backoff.
        }

        _consumerThread = new Thread(() => RunConsumerLoop(stoppingToken))
        {
            IsBackground = true,
            Name = "CoreGuard.ETW.ProcessMonitor"
        };
        _consumerThread.Start();
    }

    private unsafe bool TryStartTraceSession()
    {
        try
        {
            StopExistingSessionByName();

            var props = AllocTraceProperties(SessionName);
            try
            {
                fixed (char* pSessionName = SessionName)
                {
                    ulong sessionHandle = 0;
                    var startErr = PInvoke.StartTrace(&sessionHandle, new PCWSTR(pSessionName), props);
                    if (startErr == WIN32_ERROR.ERROR_ALREADY_EXISTS)
                    {
                        PInvoke.ControlTrace(0, new PCWSTR(pSessionName), props, EVENT_TRACE_CONTROL.EVENT_TRACE_CONTROL_STOP);
                        NativeMemory.Free(props);
                        props = AllocTraceProperties(SessionName);
                        startErr = PInvoke.StartTrace(&sessionHandle, new PCWSTR(pSessionName), props);
                    }

                    if (startErr != WIN32_ERROR.ERROR_SUCCESS)
                    {
                        _logger.LogWarning("ETW StartTrace failed ({Error}); falling back to 1s process loop until retry.", startErr);
                        return false;
                    }

                    _sessionHandle = sessionHandle;
                }
            }
            finally
            {
                NativeMemory.Free(props);
            }

            var providerGuid = MicrosoftWindowsKernelProcessProvider;
            var enableErr = PInvoke.EnableTraceEx2(
                _sessionHandle,
                &providerGuid,
                EventControlCodeEnableProvider,
                TraceLevelInformation,
                KeywordProcess,
                0,
                0,
                null);

            if (enableErr != WIN32_ERROR.ERROR_SUCCESS)
            {
                _logger.LogWarning("ETW EnableTraceEx2 failed ({Error}); falling back to 1s process loop until retry.", enableErr);
                StopSession();
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "ETW kernel process monitor failed to initialize; continuing with 1s polling.");
            return false;
        }
    }

    private unsafe void RunConsumerLoop(CancellationToken stoppingToken)
    {
        using var stopReg = stoppingToken.Register(StopSession);
        var backoffSeconds = new[] { 2, 5, 15, 30 };
        var failureCount = 0;
        var hasStartedOnce = false;
        var handles = stackalloc PROCESSTRACE_HANDLE[1];

        while (!stoppingToken.IsCancellationRequested)
        {
            if (_sessionHandle == 0 && !TryStartTraceSession())
            {
                var delaySec = backoffSeconds[Math.Min(failureCount, backoffSeconds.Length - 1)];
                failureCount++;
                if (stoppingToken.WaitHandle.WaitOne(TimeSpan.FromSeconds(delaySec)))
                {
                    break;
                }

                continue;
            }

            var namePtr = Marshal.StringToCoTaskMemUni(SessionName);
            try
            {
                var logfile = new EVENT_TRACE_LOGFILEW
                {
                    LoggerName = new PWSTR((char*)namePtr)
                };
                logfile.Anonymous1.ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord;
                logfile.Anonymous2.EventRecordCallback = &OnEventRecord;

                _traceHandle = PInvoke.OpenTrace(ref logfile);
                if (_traceHandle.Value == InvalidTraceHandleValue)
                {
                    _logger.LogWarning("ETW OpenTrace failed ({Error}); scheduling restart.", Marshal.GetLastWin32Error());
                }
                else
                {
                    Volatile.Write(ref _isActive, 1);
                    failureCount = 0;
                    _logger.LogInformation(hasStartedOnce
                        ? "Real-time ETW kernel process monitor recovered."
                        : "Real-time ETW kernel process monitor started.");
                    hasStartedOnce = true;

                    handles[0] = _traceHandle;
                    var rc = PInvoke.ProcessTrace(handles, 1, null, null);
                    if (rc != WIN32_ERROR.ERROR_SUCCESS && rc != WIN32_ERROR.ERROR_CANCELLED && !stoppingToken.IsCancellationRequested)
                    {
                        _logger.LogWarning("ETW ProcessTrace exited unexpectedly ({Error}); restarting session.", rc);
                    }
                }
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                _logger.LogWarning(ex, "ETW ProcessTrace terminated unexpectedly; restarting session.");
            }
            finally
            {
                Volatile.Write(ref _isActive, 0);
                Marshal.FreeCoTaskMem(namePtr);
                CloseTraceHandle();
                StopSession();
            }

            if (stoppingToken.IsCancellationRequested)
            {
                break;
            }

            var waitSec = backoffSeconds[Math.Min(failureCount, backoffSeconds.Length - 1)];
            failureCount++;
            if (stoppingToken.WaitHandle.WaitOne(TimeSpan.FromSeconds(waitSec)))
            {
                break;
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnEventRecord(EVENT_RECORD* eventRecord)
    {
        var instance = s_activeInstance;
        if (instance is null || eventRecord is null)
        {
            return;
        }

        var eventId = eventRecord->EventHeader.EventDescriptor.Id;
        if ((eventId != ProcessStartEventId && eventId != ProcessStopEventId) ||
            eventRecord->UserData is null ||
            eventRecord->UserDataLength < sizeof(uint))
        {
            return;
        }

        var pid = *(uint*)eventRecord->UserData;
        if (pid <= 4 || pid == (uint)Environment.ProcessId)
        {
            return;
        }

        if (eventId == ProcessStartEventId)
        {
            // Microsoft-Windows-Kernel-Process Event ID 1 layout:
            // offset 0: uint ProcessID, offset 4: ulong CreateTime, offset 12: uint ParentProcessID
            uint parentPid = eventRecord->UserDataLength >= 16
                ? *(uint*)((byte*)eventRecord->UserData + 12)
                : eventRecord->EventHeader.ProcessId;
            if (parentPid == 0 || parentPid == pid)
            {
                parentPid = eventRecord->EventHeader.ProcessId;
            }

            instance._eventChannel.Writer.TryWrite(new EtwProcessEvent((int)pid, (int)parentPid, IsStart: true));
        }
        else
        {
            instance._eventChannel.Writer.TryWrite(new EtwProcessEvent((int)pid, 0, IsStart: false));
        }
    }

    private unsafe void StopExistingSessionByName()
    {
        var props = AllocTraceProperties(SessionName);
        try
        {
            fixed (char* pSessionName = SessionName)
            {
                PInvoke.ControlTrace(0, new PCWSTR(pSessionName), props, EVENT_TRACE_CONTROL.EVENT_TRACE_CONTROL_STOP);
            }
        }
        catch
        {
            // Ignore when no prior session exists.
        }
        finally
        {
            NativeMemory.Free(props);
        }
    }

    private unsafe void StopSession()
    {
        var handle = Interlocked.Exchange(ref _sessionHandle, 0);
        if (handle == 0)
        {
            return;
        }

        var props = AllocTraceProperties(SessionName);
        try
        {
            PInvoke.ControlTrace(handle, default(PCWSTR), props, EVENT_TRACE_CONTROL.EVENT_TRACE_CONTROL_STOP);
        }
        catch
        {
            // Best-effort shutdown.
        }
        finally
        {
            NativeMemory.Free(props);
        }
    }

    private void CloseTraceHandle()
    {
        if (_traceHandle.Value != InvalidTraceHandleValue)
        {
            try
            {
                PInvoke.CloseTrace(_traceHandle);
            }
            catch
            {
                // Ignore close errors during teardown.
            }

            _traceHandle = new PROCESSTRACE_HANDLE(InvalidTraceHandleValue);
        }
    }

    private static unsafe EVENT_TRACE_PROPERTIES* AllocTraceProperties(string sessionName)
    {
        var headerBytes = (uint)sizeof(EVENT_TRACE_PROPERTIES);
        // Reserve generous trailing storage (1024 WCHARs) so ControlTrace never fails with ERROR_MORE_DATA.
        var nameBytes = (uint)(Math.Max(1024, sessionName.Length + 1) * sizeof(char));
        var totalBytes = headerBytes + nameBytes;
        var ptr = (EVENT_TRACE_PROPERTIES*)NativeMemory.AllocZeroed(totalBytes);
        ptr->Wnode.BufferSize = totalBytes;
        ptr->Wnode.Flags = WnodeFlagTracedGuid;
        ptr->Wnode.ClientContext = 1; // QPC timestamps
        ptr->LogFileMode = EventTraceRealTimeMode;
        ptr->LoggerNameOffset = headerBytes;
        ptr->LogFileNameOffset = 0;
        return ptr;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Volatile.Write(ref _isActive, 0);
        StopSession();
        CloseTraceHandle();
        _eventChannel.Writer.TryComplete();
        if (ReferenceEquals(s_activeInstance, this))
        {
            s_activeInstance = null;
        }
    }
}
