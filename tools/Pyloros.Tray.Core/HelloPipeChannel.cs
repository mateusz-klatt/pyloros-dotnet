using System.Buffers.Binary;

namespace Pyloros.Tray.Core;

public sealed class HelloPipeChannel : IDisposable
{
    private readonly Stream _input;
    private readonly Stream _output;
    private readonly bool _leaveOpen;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private bool _disposed;

    public HelloPipeChannel(Stream input, Stream output, bool leaveOpen = false)
    {
        _input = input ?? throw new ArgumentNullException(nameof(input));
        _output = output ?? throw new ArgumentNullException(nameof(output));
        _leaveOpen = leaveOpen;
    }

    public async Task<HelloFrame?> ReadFrameAsync(CancellationToken cancellationToken)
    {
        byte[] prefix = new byte[HelloPipeProtocol.FrameLengthPrefixBytes];
        int firstRead = await ReadAtLeastOrEofAsync(_input, prefix, cancellationToken).ConfigureAwait(false);
        if (firstRead == 0)
            return null;
        if (firstRead != prefix.Length)
            throw new InvalidDataException("Truncated Hello frame length prefix.");

        uint frameLength = BinaryPrimitives.ReadUInt32LittleEndian(prefix);
        if (frameLength < HelloPipeProtocol.MinFrameLength || frameLength > HelloPipeProtocol.MaxFrameLength)
            throw new InvalidDataException($"Hello frame length {frameLength} out of bounds.");

        byte[] body = new byte[frameLength];
        int bodyRead = await ReadAtLeastOrEofAsync(_input, body, cancellationToken).ConfigureAwait(false);
        if (bodyRead != body.Length)
            throw new InvalidDataException("Truncated Hello frame payload.");

        if (!HelloPipeProtocol.TryDecodeFrame(body, out HelloFrame? frame) || frame is null)
            throw new InvalidDataException("Malformed Hello frame.");

        return frame;
    }

    public async Task WriteFrameAsync(HelloFrame frame, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(frame);
        byte[] wire = HelloPipeProtocol.EncodeFrame(frame);
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            await _output.WriteAsync(wire, cancellationToken).ConfigureAwait(false);
            await _output.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        if (!_leaveOpen)
        {
            try { _output.Dispose(); } catch (IOException) { /* Pipe already broken on shutdown. */ }
            try { _input.Dispose(); } catch (IOException) { /* Pipe already broken on shutdown. */ }
        }
        _writeLock.Dispose();
    }

    private static async Task<int> ReadAtLeastOrEofAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), cancellationToken)
                .ConfigureAwait(false);
            if (n == 0)
                return total;
            total += n;
        }
        return total;
    }
}
