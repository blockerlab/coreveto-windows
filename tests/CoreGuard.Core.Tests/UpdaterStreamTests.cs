using CoreGuard.Core.Security;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class UpdaterStreamTests
{
    private sealed class StallingAfterFirstChunkStream : Stream
    {
        private readonly byte[] _firstChunk;
        private bool _sentFirstChunk;

        public StallingAfterFirstChunkStream(byte[] firstChunk) => _firstChunk = firstChunk;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_sentFirstChunk)
            {
                _sentFirstChunk = true;
                _firstChunk.AsMemory().CopyTo(buffer);
                return _firstChunk.Length;
            }

            // Simulate half-open TCP socket hang until cancelled by readInactivityTimeout.
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }
    }

    private sealed class MultiChunkDelayedStream : Stream
    {
        private readonly byte[][] _chunks;
        private readonly TimeSpan _delayPerChunk;
        private int _index;

        public MultiChunkDelayedStream(byte[][] chunks, TimeSpan delayPerChunk)
        {
            _chunks = chunks;
            _delayPerChunk = delayPerChunk;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_index >= _chunks.Length)
            {
                return 0;
            }

            await Task.Delay(_delayPerChunk, cancellationToken);
            var chunk = _chunks[_index++];
            chunk.AsMemory().CopyTo(buffer);
            return chunk.Length;
        }
    }

    [Fact]
    public async Task CopyStreamWithInactivityTimeoutAsync_ThrowsTimeoutExceptionOnStalledSocket()
    {
        await using var source = new StallingAfterFirstChunkStream(new byte[] { 1, 2, 3, 4 });
        using var dest = new MemoryStream();

        var ex = await Assert.ThrowsAsync<TimeoutException>(async () =>
            await UpdatePackageValidator.CopyStreamWithInactivityTimeoutAsync(
                source,
                dest,
                maxBytes: 1024,
                readInactivityTimeout: TimeSpan.FromMilliseconds(150),
                totalTimeout: TimeSpan.FromSeconds(5),
                onProgressBytes: null,
                CancellationToken.None));

        Assert.Contains("stalled", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(4, dest.Length);
    }

    [Fact]
    public async Task CopyStreamWithInactivityTimeoutAsync_SucceedsAcrossSlowActiveChunksAndReportsProgress()
    {
        var chunks = new[]
        {
            new byte[] { 10, 20, 30 },
            new byte[] { 40, 50 },
            new byte[] { 60, 70, 80, 90 },
            new byte[] { 100 }
        };
        await using var source = new MultiChunkDelayedStream(chunks, TimeSpan.FromMilliseconds(55));
        using var dest = new MemoryStream();
        var progress = new List<long>();

        var total = await UpdatePackageValidator.CopyStreamWithInactivityTimeoutAsync(
            source,
            dest,
            maxBytes: 1024,
            readInactivityTimeout: TimeSpan.FromMilliseconds(250),
            totalTimeout: TimeSpan.FromSeconds(5),
            onProgressBytes: bytes => progress.Add(bytes),
            CancellationToken.None);

        Assert.Equal(10, total);
        Assert.Equal(new byte[] { 10, 20, 30, 40, 50, 60, 70, 80, 90, 100 }, dest.ToArray());
        Assert.Equal(new long[] { 3, 5, 9, 10 }, progress);
    }

    [Fact]
    public async Task CopyStreamWithInactivityTimeoutAsync_RejectsStreamExceedingMaxBytes()
    {
        var chunks = new[] { new byte[8], new byte[8] };
        await using var source = new MultiChunkDelayedStream(chunks, TimeSpan.FromMilliseconds(5));
        using var dest = new MemoryStream();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await UpdatePackageValidator.CopyStreamWithInactivityTimeoutAsync(
                source,
                dest,
                maxBytes: 12,
                readInactivityTimeout: TimeSpan.FromSeconds(2),
                totalTimeout: TimeSpan.FromSeconds(5),
                onProgressBytes: null,
                CancellationToken.None));
    }
}
