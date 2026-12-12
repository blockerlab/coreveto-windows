using System.Buffers.Binary;

namespace CoreGuard.Core.Processes;

/// <summary>
/// Cross-platform, ARM64-safe (unaligned little-endian) binary payload parser for
/// Microsoft-Windows-Kernel-Process ETW Event ID 1 (ProcessStart) and Event ID 2 (ProcessStop).
/// Handles the Windows 10 (Versions 0-2) vs Windows 11 (Versions 3-4+) ProcessSequenceNumber layout shift.
/// </summary>
public static class KernelProcessEtwPayloadParser
{
    public const ushort ProcessStartEventId = 1;
    public const ushort ProcessStopEventId = 2;

    // Event ID 1 Versions 0-2:
    //   offset  0: UInt32   ProcessID
    //   offset  4: FILETIME CreateTime (8 bytes)
    //   offset 12: UInt32   ParentProcessID (requires >= 16 bytes)
    private const int ProcessStartV0To2ParentPidOffset = 12;
    private const int ProcessStartV0To2MinLength = 16;

    // Event ID 1 Versions 3-4+ (Windows 11):
    //   offset  0: UInt32   ProcessID
    //   offset  4: UInt64   ProcessSequenceNumber (8 bytes)
    //   offset 12: FILETIME CreateTime (8 bytes)
    //   offset 20: UInt32   ParentProcessID (requires >= 24 bytes)
    private const int ProcessStartV3PlusParentPidOffset = 20;
    private const int ProcessStartV3PlusMinLength = 24;

    public static bool TryParseEvent(
        ushort eventId,
        byte version,
        ReadOnlySpan<byte> userData,
        uint headerProcessId,
        out uint processId,
        out uint parentProcessId,
        out bool isStart)
    {
        processId = 0;
        parentProcessId = 0;
        isStart = false;

        if ((eventId != ProcessStartEventId && eventId != ProcessStopEventId) ||
            userData.Length < sizeof(uint))
        {
            return false;
        }

        processId = BinaryPrimitives.ReadUInt32LittleEndian(userData);
        if (eventId == ProcessStopEventId)
        {
            isStart = false;
            return true;
        }

        isStart = true;
        var parentOffset = version >= 3
            ? ProcessStartV3PlusParentPidOffset
            : ProcessStartV0To2ParentPidOffset;
        var minLength = version >= 3
            ? ProcessStartV3PlusMinLength
            : ProcessStartV0To2MinLength;

        var parsedParentPid = userData.Length >= minLength
            ? BinaryPrimitives.ReadUInt32LittleEndian(userData.Slice(parentOffset, sizeof(uint)))
            : headerProcessId;

        if (parsedParentPid == 0 || parsedParentPid == processId)
        {
            parsedParentPid = headerProcessId != processId ? headerProcessId : 0;
        }

        parentProcessId = parsedParentPid;
        return true;
    }
}
