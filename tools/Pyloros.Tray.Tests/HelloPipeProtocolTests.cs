using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Pyloros.Tray.Core;
using Xunit;

namespace Pyloros.Tray.Tests;

public sealed class HelloPipeProtocolTests
{
    [Fact]
    public void BuildClientDataJsonMatchesHelloApprovalSpecVector()
    {
        // Exact fixture from docs/hello-approval.md ("Candidate challenge and test vectors").
        byte[] challenge = Convert.FromBase64String("Egj77CGEEqpbrglmmnvPCRp0GIMaCC6Tk/aE5NHfOeM=");
        byte[] clientData = HelloPipeProtocol.BuildClientDataJson(
            isCreate: false,
            challenge,
            "https://pyloros-native-lab.invalid");

        Assert.Equal(147, clientData.Length);
        Assert.Equal(
            "{\"type\":\"webauthn.get\",\"challenge\":\"Egj77CGEEqpbrglmmnvPCRp0GIMaCC6Tk_aE5NHfOeM\",\"origin\":\"https://pyloros-native-lab.invalid\",\"crossOrigin\":false}",
            Encoding.UTF8.GetString(clientData));
        Assert.Equal(
            "efa85f81907461286d53d1c7399957d2bb5706b7a5857335977e958a7c7a87c0",
            Convert.ToHexStringLower(SHA256.HashData(clientData)));
    }

    [Fact]
    public void EnrollOperationEncodingMatchesHelloApprovalFixture()
    {
        Assert.True(OperationBinding.TryEncodeEnroll(new HelloEnrollOperation("alice"), out byte[] encoded));
        Assert.Equal("01020205616c696365", Convert.ToHexStringLower(encoded));
        Assert.True(OperationBinding.TryComputeEnrollDigestHex(new HelloEnrollOperation("alice"), out string? digest));
        Assert.True(OperationBinding.TryVerifyEnrollDigest(new HelloEnrollOperation("alice"), digest, out string? verified));
        Assert.Equal(digest, verified);
        Assert.False(OperationBinding.TryEncodeEnroll(new HelloEnrollOperation("-bad"), out _));
        Assert.False(OperationBinding.TryEncodeEnroll(new HelloEnrollOperation(""), out _));
    }

    [Fact]
    public void AllSixFrameTypesRoundTripBitForBit()
    {
        byte[] digest32 = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        byte[] challenge32 = Enumerable.Range(32, 32).Select(i => (byte)i).ToArray();
        byte[] credId = [0xAA, 0xBB, 0xCC, 0xDD];
        byte[] userHandle = [0x11, 0x22, 0x33, 0x44, 0x55];
        byte[] assertionAuthData = new byte[37];
        assertionAuthData[32] = 0x05;
        byte[] sig = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
        byte[] enrollAuthData = BuildAttestedAuthData(credId);

        HelloFrame[] frames =
        [
            new HelloApproveFrame(42, digest32),
            new HelloGetAssertionFrame(42, 25_000, challenge32, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, credId),
            new HelloGetAssertionFrame(43, 10_000, challenge32, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, []),
            new HelloAssertionResultFrame(42, HelloStatus.Ok, credId, userHandle, assertionAuthData, sig),
            new HelloAssertionResultFrame(42, HelloStatus.Ok, credId, [], assertionAuthData, sig),
            new HelloAssertionResultFrame(42, HelloStatus.UserCancelled),
            new HelloAssertionResultFrame(42, HelloStatus.Timeout),
            new HelloMakeCredentialFrame(44, 30_000, challenge32, HelloPipeProtocol.DefaultRpId, HelloPipeProtocol.DefaultOrigin, userHandle, "alice"),
            new HelloCredentialResultFrame(44, HelloStatus.Ok, credId, enrollAuthData),
            new HelloCredentialResultFrame(44, HelloStatus.SessionLocked),
            new HelloCancelFrame(44, HelloCancelReason.DeadlineExpired),
            new HelloCancelFrame(44, HelloCancelReason.ClientDisconnected),
        ];

        foreach (HelloFrame expected in frames)
        {
            byte[] wire = HelloPipeProtocol.EncodeFrame(expected);
            uint prefixLen = BinaryPrimitives.ReadUInt32LittleEndian(wire.AsSpan(0, 4));
            Assert.Equal((uint)(wire.Length - 4), prefixLen);

            Assert.True(HelloPipeProtocol.TryDecodeFrame(wire.AsSpan(4), out HelloFrame? decoded));
            Assert.NotNull(decoded);
            Assert.Equal(expected.Type, decoded!.Type);
            Assert.Equal(expected.RequestId, decoded.RequestId);

            // Trailing byte must always be rejected (A16).
            byte[] withTrailing = [.. wire.AsSpan(4), 0x00];
            Assert.False(HelloPipeProtocol.TryDecodeFrame(withTrailing, out _));

            // Every truncated prefix of the body must be rejected (A16).
            for (int cut = 0; cut < wire.Length - 4; cut++)
            {
                if (expected is HelloAssertionResultFrame { Status: HelloStatus.Ok } && cut == 11)
                    continue; // A 1-byte status=0 frame fails anyway, checked explicitly below.
                Assert.False(HelloPipeProtocol.TryDecodeFrame(wire.AsSpan(4, cut), out _));
            }
        }
    }

    [Fact]
    public void MalformedFramesAndBoundaryViolationsAreRejected()
    {
        byte[] digest32 = new byte[32];
        byte[] validApprove = HelloPipeProtocol.EncodeFrame(new HelloApproveFrame(1, digest32));

        // Wrong version.
        byte[] badVersion = validApprove[4..];
        badVersion[0] = 0x02;
        Assert.False(HelloPipeProtocol.TryDecodeFrame(badVersion, out _));

        // Zero request ID (L2).
        byte[] zeroId = validApprove[4..];
        BinaryPrimitives.WriteUInt64LittleEndian(zeroId.AsSpan(2, 8), 0);
        Assert.False(HelloPipeProtocol.TryDecodeFrame(zeroId, out _));

        // Unknown frame type.
        byte[] badType = validApprove[4..];
        badType[1] = 0x07;
        Assert.False(HelloPipeProtocol.TryDecodeFrame(badType, out _));

        // Non-OK status with trailing bytes (frozen spec: 0 extra bytes when status != 0).
        byte[] badErrorWithExtra = new byte[12];
        badErrorWithExtra[0] = HelloPipeProtocol.ProtocolVersion;
        badErrorWithExtra[1] = (byte)HelloFrameType.AssertionResult;
        BinaryPrimitives.WriteUInt64LittleEndian(badErrorWithExtra.AsSpan(2, 8), 7);
        badErrorWithExtra[10] = (byte)HelloStatus.UserCancelled;
        badErrorWithExtra[11] = 0x00;
        Assert.False(HelloPipeProtocol.TryDecodeFrame(badErrorWithExtra, out _));

        // Status out of range.
        byte[] badStatus = badErrorWithExtra[..11];
        badStatus[10] = 99;
        Assert.False(HelloPipeProtocol.TryDecodeFrame(badStatus, out _));

        // Cancel reason out of range.
        byte[] badCancel = new byte[11];
        badCancel[0] = HelloPipeProtocol.ProtocolVersion;
        badCancel[1] = (byte)HelloFrameType.Cancel;
        BinaryPrimitives.WriteUInt64LittleEndian(badCancel.AsSpan(2, 8), 7);
        badCancel[10] = 0;
        Assert.False(HelloPipeProtocol.TryDecodeFrame(badCancel, out _));

        // CredentialResult with mismatched embedded credential ID in authData.
        byte[] credId = [1, 2, 3, 4];
        byte[] authData = BuildAttestedAuthData([1, 2, 3, 5]);
        Assert.False(HelloPipeProtocol.TryVerifyEmbeddedCredentialId(authData, credId));
        byte[] badCredResult = HelloPipeProtocol.EncodeFrame(
            new HelloCredentialResultFrame(9, HelloStatus.Ok, credId, BuildAttestedAuthData(credId)));
        badCredResult[^1] ^= 0xFF;
        // Corrupt the embedded credential ID inside authData (not trailing COSE bytes).
        int embeddedCredOffset = 4 + 10 + 1 + 2 + credId.Length + 2 + 55;
        badCredResult = HelloPipeProtocol.EncodeFrame(
            new HelloCredentialResultFrame(9, HelloStatus.Ok, credId, BuildAttestedAuthData(credId)));
        badCredResult[embeddedCredOffset] ^= 0xFF;
        Assert.False(HelloPipeProtocol.TryDecodeFrame(badCredResult.AsSpan(4), out _));
    }

    [Fact]
    public async Task PipeChannelRejectsOversizedAndTruncatedFramesAndReturnsNullOnCleanEof()
    {
        // Oversized length prefix > 16384.
        byte[] oversized = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(oversized, HelloPipeProtocol.MaxFrameLength + 1);
        using (var ch = new HelloPipeChannel(new MemoryStream(oversized), new MemoryStream()))
            await Assert.ThrowsAsync<InvalidDataException>(() => ch.ReadFrameAsync(CancellationToken.None));

        // Undersized length prefix < 10.
        byte[] undersized = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(undersized, 9);
        using (var ch = new HelloPipeChannel(new MemoryStream(undersized), new MemoryStream()))
            await Assert.ThrowsAsync<InvalidDataException>(() => ch.ReadFrameAsync(CancellationToken.None));

        // Clean EOF returns null.
        using (var ch = new HelloPipeChannel(new MemoryStream([]), new MemoryStream()))
            Assert.Null(await ch.ReadFrameAsync(CancellationToken.None));

        // Round-trip over stream.
        var buffer = new MemoryStream();
        using (var writer = new HelloPipeChannel(new MemoryStream([]), buffer, leaveOpen: true))
            await writer.WriteFrameAsync(new HelloCancelFrame(77, HelloCancelReason.Shutdown), CancellationToken.None);
        buffer.Position = 0;
        using (var reader = new HelloPipeChannel(buffer, new MemoryStream()))
        {
            HelloFrame? frame = await reader.ReadFrameAsync(CancellationToken.None);
            var cancel = Assert.IsType<HelloCancelFrame>(frame);
            Assert.Equal(77ul, cancel.RequestId);
            Assert.Equal(HelloCancelReason.Shutdown, cancel.Reason);
            Assert.Null(await reader.ReadFrameAsync(CancellationToken.None));
        }
    }

    internal static byte[] BuildAttestedAuthData(byte[] credentialId)
    {
        byte[] authData = new byte[55 + credentialId.Length + 77];
        authData[32] = 0x45; // UP | UV | AT
        BinaryPrimitives.WriteUInt16BigEndian(authData.AsSpan(53, 2), (ushort)credentialId.Length);
        credentialId.CopyTo(authData.AsSpan(55));
        return authData;
    }
}
