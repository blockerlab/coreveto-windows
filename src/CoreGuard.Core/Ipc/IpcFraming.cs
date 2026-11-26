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
        using var ms = new MemoryStream(capacity: 4096);
        var buffer = ArrayPool<byte>.Shared.Rent(4096);

        try
        {
            while (true)
            {
                var read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken);
                if (read == 0)
                {
                    if (ms.Length == 0)
                    {
                        return default;
                    }

                    break;
                }

                var newlineIdx = Array.IndexOf(buffer, (byte)'\n', 0, read);
                var bytesToTake = newlineIdx >= 0 ? newlineIdx : read;

                if (ms.Length + bytesToTake > MaxFrameBytes)
                {
                    throw new InvalidDataException($"Incoming IPC frame exceeded {MaxFrameBytes} byte limit.");
                }

                if (bytesToTake > 0)
                {
                    ms.Write(buffer, 0, bytesToTake);
                }

                if (newlineIdx >= 0)
                {
                    var extraBytes = read - newlineIdx - 1;
                    if (extraBytes > 0 && stream.CanSeek)
                    {
                        stream.Seek(-extraBytes, SeekOrigin.Current);
                    }

                    break;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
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

        return JsonSerializer.Deserialize<T>(text, CompactJsonOptions);
    }
}
