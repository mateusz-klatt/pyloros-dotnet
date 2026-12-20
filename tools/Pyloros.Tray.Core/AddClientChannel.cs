using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Pyloros.Tray.Core;

/// <summary>The files a new client needs.</summary>
public sealed record ClientFiles(Guid CandidateId, byte[] CaCertificate, byte[] Certificate, byte[] Key) : IDisposable
{
    public void Dispose() => CryptographicOperations.ZeroMemory(Key);
}

/// <summary>
/// Messages between the elevated step and the tray. Each one is a type byte, a length and a
/// payload. The elevated step sends the files, waits for Accept, changes proxy.conf and sends Done.
/// </summary>
public static class AddClientChannel
{
    public static readonly TimeSpan TimeLimit = TimeSpan.FromMinutes(2);

    private const int MaxPayload = 65536;
    private const int HeaderSize = 5;

    private enum MessageType : byte
    {
        CaCertificate = 1,
        Certificate,
        Key,
        Accept,
        Done,
        Error,
        CandidateId,
    }

    public static string PipeName(Guid id) => $"PylorosTray-AddClient-{id:N}";

    public static async Task SendFilesAsync(Stream stream, ClientFiles files, CancellationToken token)
    {
        // Send an identifier, never a path for the tray to open.
        await WriteAsync(stream, MessageType.CandidateId, files.CandidateId.ToByteArray(), token);
        await WriteAsync(stream, MessageType.CaCertificate, files.CaCertificate, token);
        await WriteAsync(stream, MessageType.Certificate, files.Certificate, token);
        await WriteAsync(stream, MessageType.Key, files.Key, token);
    }

    public static async Task<ClientFiles> ReceiveFilesAsync(Stream stream, CancellationToken token)
    {
        byte[] id = await ReadAsync(stream, MessageType.CandidateId, token);
        if (id.Length != 16)
            throw new IOException("Invalid configuration identifier.");
        return new ClientFiles(new Guid(id),
            await ReadAsync(stream, MessageType.CaCertificate, token),
            await ReadAsync(stream, MessageType.Certificate, token),
            await ReadAsync(stream, MessageType.Key, token));
    }

    public static Task SendAcceptAsync(Stream stream, CancellationToken token) =>
        WriteAsync(stream, MessageType.Accept, [], token);

    public static Task ReceiveAcceptAsync(Stream stream, CancellationToken token) =>
        ReadAsync(stream, MessageType.Accept, token);

    public static Task SendDoneAsync(Stream stream, CancellationToken token) =>
        WriteAsync(stream, MessageType.Done, [], token);

    public static Task ReceiveDoneAsync(Stream stream, CancellationToken token) =>
        ReadAsync(stream, MessageType.Done, token);

    public static Task SendErrorAsync(Stream stream, string message, CancellationToken token) =>
        WriteAsync(stream, MessageType.Error, Encoding.UTF8.GetBytes(message), token);

    private static async Task WriteAsync(Stream stream, MessageType type, byte[] payload, CancellationToken token)
    {
        var header = new byte[HeaderSize];
        header[0] = (byte)type;
        BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(1), payload.Length);
        await stream.WriteAsync(header, token);
        if (payload.Length > 0)
            await stream.WriteAsync(payload, token);
    }

    private static async Task<byte[]> ReadAsync(Stream stream, MessageType expected, CancellationToken token)
    {
        var header = new byte[HeaderSize];
        await stream.ReadExactlyAsync(header, token);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(1));
        if (length is < 0 or > MaxPayload)
            throw new IOException("Message length is out of range.");
        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, token);

        var type = (MessageType)header[0];
        if (type == MessageType.Error)
            throw new AddClientException(Encoding.UTF8.GetString(payload));
        return type == expected ? payload : throw new IOException("Unexpected message.");
    }
}
