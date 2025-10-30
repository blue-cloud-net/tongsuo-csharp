namespace TongsuoCrypto.Core;

/// <summary>
/// The kinds of status that 
/// </summary>
public enum StatusType
{
    /// <summary>
    /// The status nibble has the value 0
    /// </summary>
    Development,

    /// <summary>
    /// The status nibble is 1 to 14 (0x0e)
    /// </summary>
    Beta,

    /// <summary>
    /// The status nibble is 0x0f
    /// </summary>
    Release,
}