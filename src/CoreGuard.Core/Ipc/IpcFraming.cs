using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CoreGuard.Core.Ipc;

/// <summary>
/// Newline-delimited compact UTF-8 JSON framing (max 4 MiB per frame) shared across
/// CoreGuard.Service, CoreGuard.Agent, and CoreGuard.App over Named Pipe IPC.
/// Mirrors coreguard-mac UnixSocketFraming.swift.
/// </summary>
public static class IpcFraming
{
    public const int MaxFrameBytes = 4 * 1024 * 1024;

    private static readonly JsonSerializerOptions CompactJsonOptions = CreateCompactOptions();

    private static JsonSerializerOptions CreateCompactOptions()
    {
        var opts = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true,
            WriteIndented = false
        };
        opts.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase));
        return opts;
    }

    public static async Task WriteFrameAsync<T>(Stream stream, T message, CancellationToken cancellationToken)
    {
        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(message, CompactJsonOptions);
        if (jsonBytes.Length > MaxFrameBytes)
        {
            throw new InvalidOperationException($"IPC frame exceeds {MaxFrameBytes} byte limit ({jsonBytes.Length} bytes).");
        }

        var framed = new byte[jsonBytes.Length + 1];
        Buffer.BlockCopy(jsonBytes, 0, framed, 0, jsonBytes.Length);
        framed[^1] = (byte)'\n';

        await stream.WriteAsync(framed, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    public static async Task<T?> ReadFrameAsync<T>(Stream stream, CancellationToken cancellationToken)
    {
        var reader = new IpcFrameReader(stream);
        var result = await reader.ReadFrameAsync<T>(cancellationToken);
        if (stream.CanSeek && reader.BufferedByteCount > 0)
        {
            stream.Seek(-reader.BufferedByteCount, SeekOrigin.Current);
        }

        return result;
    }
}

/// <summary>
/// Stateful buffered frame reader for non-seekable streams (such as NamedPipeStream) that preserves
/// unread pipelined bytes received after a newline delimiter for subsequent frame reads.
/// </summary>
public sealed class IpcFrameReader(Stream stream)
{
    private readonly byte[] _carryBuffer = new byte[8192];
    private int _carryOffset;
    private int _carryCount;

    internal int BufferedByteCount => _carryCount;

    public async Task<T?> ReadFrameAsync<T>(CancellationToken cancellationToken)
    {
        using var ms = new MemoryStream(capacity: 4096);
        var rent = ArrayPool<byte>.Shared.Rent(4096);

        try
        {
            while (true)
            {
                if (_carryCount > 0)
                {
                    var newlineIdx = Array.IndexOf(_carryBuffer, (byte)'\n', _carryOffset, _carryCount);
                    if (newlineIdx >= 0)
                    {
                        var take = newlineIdx - _carryOffset;
                        if (ms.Length + take > IpcFraming.MaxFrameBytes)
                        {
                            throw new InvalidDataException($"Incoming IPC frame exceeded {IpcFraming.MaxFrameBytes} byte limit.");
                        }

                        if (take > 0)
                        {
                            ms.Write(_carryBuffer, _carryOffset, take);
                        }

                        var consumed = take + 1;
                        _carryOffset += consumed;
                        _carryCount -= consumed;
                        if (_carryCount == 0)
                        {
                            _carryOffset = 0;
                        }

                        break;
                    }

                    if (ms.Length + _carryCount > IpcFraming.MaxFrameBytes)
                    {
                        throw new InvalidDataException($"Incoming IPC frame exceeded {IpcFraming.MaxFrameBytes} byte limit.");
                    }

                    ms.Write(_carryBuffer, _carryOffset, _carryCount);
                    _carryOffset = 0;
                    _carryCount = 0;
                }

                var read = await stream.ReadAsync(rent.AsMemory(0, rent.Length), cancellationToken);
                if (read == 0)
                {
                    if (ms.Length == 0)
                    {
                        return default;
                    }

                    throw new EndOfStreamException("IPC stream ended before frame delimiter.");
                }

                var nlIdx = Array.IndexOf(rent, (byte)'\n', 0, read);
                var bytesToTake = nlIdx >= 0 ? nlIdx : read;
                if (ms.Length + bytesToTake > IpcFraming.MaxFrameBytes)
                {
                    throw new InvalidDataException($"Incoming IPC frame exceeded {IpcFraming.MaxFrameBytes} byte limit.");
                }

                if (bytesToTake > 0)
                {
                    ms.Write(rent, 0, bytesToTake);
                }

                if (nlIdx >= 0)
                {
                    var extraBytes = read - nlIdx - 1;
                    if (extraBytes > 0)
                    {
                        if (extraBytes > _carryBuffer.Length)
                        {
                            throw new InvalidDataException($"Unexpected carry buffer overflow ({extraBytes} bytes).");
                        }

                        Buffer.BlockCopy(rent, nlIdx + 1, _carryBuffer, 0, extraBytes);
                        _carryOffset = 0;
                        _carryCount = extraBytes;
                    }

                    break;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rent);
        }

        if (ms.Length == 0)
        {
            return default;
        }

        var text = Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length).Trim();
        if (string.IsNullOrEmpty(text))
        {
            return default;
        }

        return JsonSerializer.Deserialize<T>(text, CompactOptionsProxy.Options);
    }

    private static class CompactOptionsProxy
    {
        public static readonly JsonSerializerOptions Options = Create();

        private static JsonSerializerOptions Create()
        {
            var opts = new JsonSerializerOptions
            {
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                PropertyNameCaseInsensitive = true,
                WriteIndented = false
            };
            opts.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase));
            return opts;
        }
    }
}
