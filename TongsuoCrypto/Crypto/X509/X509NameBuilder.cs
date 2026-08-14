using TongsuoCrypto.Core.X509;

namespace TongsuoCrypto.Crypto.X509;

/// <summary>
/// 构建 X.509 证书主体名（Distinguished Name）的链式构建器。
/// </summary>
/// <example>
/// <code>
/// var name = new X509NameBuilder()
///     .CommonName("example.com")
///     .Organization("ACME Corp")
///     .Country("CN")
///     .Build();
/// </code>
/// </example>
public sealed class X509NameBuilder
{
    private readonly List<(string Field, string Value)> _entries = [];

    /// <summary>添加通用名（CN）</summary>
    public X509NameBuilder CommonName(string value) => Add("CN", value);

    /// <summary>添加组织名（O）</summary>
    public X509NameBuilder Organization(string value) => Add("O", value);

    /// <summary>添加组织单元（OU）</summary>
    public X509NameBuilder OrganizationalUnit(string value) => Add("OU", value);

    /// <summary>添加国家代码（C，两字母 ISO 3166-1）</summary>
    public X509NameBuilder Country(string value) => Add("C", value);

    /// <summary>添加省/州（ST）</summary>
    public X509NameBuilder StateOrProvince(string value) => Add("ST", value);

    /// <summary>添加城市（L）</summary>
    public X509NameBuilder Locality(string value) => Add("L", value);

    /// <summary>添加电子邮件地址（emailAddress）</summary>
    public X509NameBuilder EmailAddress(string value) => Add("emailAddress", value);

    /// <summary>添加自定义字段</summary>
    public X509NameBuilder Add(string field, string value)
    {
        _entries.Add((field, value));
        return this;
    }

    /// <summary>
    /// 构建 <see cref="X509Name"/> 对象（调用方负责 Dispose）。
    /// </summary>
    public X509Name Build()
    {
        var name = new X509Name();
        foreach (var (field, value) in _entries)
            name.AddEntry(field, value);
        return name;
    }
}
