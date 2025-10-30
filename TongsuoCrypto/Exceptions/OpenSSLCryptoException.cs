namespace TongsuoCrypto.Exceptions;

/// <summary>
/// Exception thrown when an OpenSSL/Tongsuo crypto operation fails
/// </summary>
public class OpenSSLCryptoException : Exception
{
    /// <summary>
    /// The error code returned by the native function
    /// </summary>
    public int ErrorCode { get; }

    /// <summary>
    /// Creates a new OpenSSLCryptoException with a message
    /// </summary>
    /// <param name="message">Error message</param>
    public OpenSSLCryptoException(string message) 
        : base(message)
    {
        ErrorCode = 0;
    }

    /// <summary>
    /// Creates a new OpenSSLCryptoException with a message and error code
    /// </summary>
    /// <param name="message">Error message</param>
    /// <param name="errorCode">Native error code</param>
    public OpenSSLCryptoException(string message, int errorCode) 
        : base($"{message} (Error code: {errorCode})")
    {
        ErrorCode = errorCode;
    }

    /// <summary>
    /// Creates a new OpenSSLCryptoException with a message and inner exception
    /// </summary>
    /// <param name="message">Error message</param>
    /// <param name="innerException">Inner exception</param>
    public OpenSSLCryptoException(string message, Exception innerException) 
        : base(message, innerException)
    {
        ErrorCode = 0;
    }

    /// <summary>
    /// Creates a new OpenSSLCryptoException with a message, error code, and inner exception
    /// </summary>
    /// <param name="message">Error message</param>
    /// <param name="errorCode">Native error code</param>
    /// <param name="innerException">Inner exception</param>
    public OpenSSLCryptoException(string message, int errorCode, Exception innerException) 
        : base($"{message} (Error code: {errorCode})", innerException)
    {
        ErrorCode = errorCode;
    }
}
