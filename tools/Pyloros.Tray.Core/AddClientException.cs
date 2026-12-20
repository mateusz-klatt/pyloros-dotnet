namespace Pyloros.Tray.Core;

/// <summary>A failure whose message is written for the person adding the client.</summary>
public sealed class AddClientException : Exception
{
    public AddClientException(string message) : base(message) { }

    public AddClientException(string message, Exception innerException) : base(message, innerException) { }
}
