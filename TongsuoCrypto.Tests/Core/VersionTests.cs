using NUnit.Framework;
using TongsuoCrypto.Core;
using Version = TongsuoCrypto.Core.Version;

namespace TongsuoCrypto.Tests.Core
{
    /// <summary>
    /// Tongsuo版本信息单元测试
    /// </summary>
    [TestFixture]
    public class VersionTests
    {
        /// <summary>
        /// 测试GetVersionString返回非空字符串
        /// </summary>
        [Test]
        public void GetVersionString_ShouldReturnNonEmptyString()
        {
            // Act - 使用枚举测试所有版本类型
            string version = Version.GetVersionString(VersionFormatType.OpenSSLVersion);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
            
            version = Version.GetVersionString(VersionFormatType.OpenSSLCFlags);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
            
            version = Version.GetVersionString(VersionFormatType.OpenSSLBuiltOn);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
            
            version = Version.GetVersionString(VersionFormatType.OpenSSLPlatform);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
            
            version = Version.GetVersionString(VersionFormatType.OpenSSLDir);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
            
            version = Version.GetVersionString(VersionFormatType.OpenSSLEnginesDir);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
            
            version = Version.GetVersionString(VersionFormatType.OpenSSLVersionString);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
            
            version = Version.GetVersionString(VersionFormatType.OpenSSLFullVersionString);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
            
            version = Version.GetVersionString(VersionFormatType.OpenSSLModulesDir);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
            
            version = Version.GetVersionString(VersionFormatType.OpenSSLCpuInfo);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
            
            version = Version.GetVersionString(VersionFormatType.TongsuoVersion);
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version, Is.Not.EqualTo("Unknown Version"));
        }

        /// <summary>
        /// 测试GetTongsuoVersionString返回Tongsuo版本
        /// </summary>
        [Test]
        public void GetTongsuoVersionString_ShouldReturnTongsuoVersion()
        {
            // Act
            string version = Version.GetTongsuoVersionString();

            // Assert
            Assert.That(version, Is.Not.Null);
            Assert.That(version, Is.Not.Empty);
            Assert.That(version.ToLower(), Does.Contain("tongsuo"));
        }

        /// <summary>
        /// 测试GetVersionNumber返回有效的版本号
        /// </summary>
        [Test]
        public void GetVersionNumber_ShouldReturnValidNumber()
        {
            // Act
            uint versionNum = Version.GetOpenSSLVersionNumber();

            // Assert
            Assert.That(versionNum, Is.GreaterThan(0));
        }

        /// <summary>
        /// 测试GetTongsuoVersionNumber返回有效的版本号
        /// </summary>
        [Test]
        public void GetTongsuoVersionNumber_ShouldReturnValidNumber()
        {
            // Act
            uint versionNum = Version.GetTongsuoVersionNumber();

            // Assert
            Assert.That(versionNum, Is.GreaterThan(0));
        }

        /// <summary>
        /// 测试Version.Library属性返回有效的Version对象
        /// </summary>
        [Test]
        public void Library_ShouldReturnValidVersionObject()
        {
            // Act
            var version = Version.Library;

            // Assert
            Assert.That(version, Is.Not.Null);
            Assert.That(version.Raw, Is.GreaterThan(0));
            Assert.That(version.Major, Is.GreaterThan(0));
            Assert.That(version.Minor, Is.GreaterThanOrEqualTo(0));
            Assert.That(version.Fix, Is.GreaterThanOrEqualTo(0));
        }

        /// <summary>
        /// 测试Version对象的ToString方法
        /// </summary>
        [Test]
        public void Version_ToString_ShouldReturnFormattedString()
        {
            // Act
            var version = Version.Library;
            string versionString = version.ToString();

            // Assert
            Assert.That(versionString, Is.Not.Null);
            Assert.That(versionString, Is.Not.Empty);
            Assert.That(versionString, Does.Contain("."));
            Assert.That(versionString, Does.Match(@"\d+\.\d+\.\d+"));
        }

        /// <summary>
        /// 测试Version对象的Status属性
        /// </summary>
        [Test]
        public void Version_Status_ShouldReturnValidStatusType()
        {
            // Act
            var version = Version.Library;
            var status = version.Status;

            // Assert
            Assert.That(status, Is.InstanceOf<StatusType>());
            Assert.That(Enum.IsDefined(typeof(StatusType), status), Is.True);
        }

        /// <summary>
        /// 测试从原始uint值创建Version对象
        /// </summary>
        [Test]
        public void Version_Constructor_WithRawValue_ShouldCreateValidObject()
        {
            // Arrange
            uint rawValue = 0x8050000f; // Tongsuo 8.5.0 Release

            // Act
            var version = new Version(rawValue);

            // Assert
            Assert.That(version.Raw, Is.EqualTo(rawValue));
            Assert.That(version.Major, Is.EqualTo(8));
            Assert.That(version.Minor, Is.EqualTo(5));
            Assert.That(version.Fix, Is.EqualTo(0));
            Assert.That(version.Status, Is.EqualTo(StatusType.Release));
        }

        /// <summary>
        /// 测试多次调用GetVersionString返回相同结果
        /// </summary>
        [Test]
        public void GetVersionString_ShouldReturnConsistentResults()
        {
            // Act
            string version1 = Version.GetVersionString();
            string version2 = Version.GetVersionString();

            // Assert
            Assert.That(version2, Is.EqualTo(version1));
        }

        /// <summary>
        /// 测试GetVersionString不会抛出异常
        /// </summary>
        [Test]
        public void GetVersionString_ShouldNotThrowException()
        {
            // Act & Assert
            Assert.DoesNotThrow(() => Version.GetVersionString());
        }

        /// <summary>
        /// 测试所有VersionFormatType枚举值都不会抛出异常
        /// </summary>
        [Test]
        public void GetVersionString_AllVersionFormatTypes_ShouldNotThrow()
        {
            // Act & Assert
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.OpenSSLVersion));
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.OpenSSLCFlags));
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.OpenSSLBuiltOn));
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.OpenSSLPlatform));
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.OpenSSLDir));
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.OpenSSLEnginesDir));
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.OpenSSLVersionString));
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.OpenSSLFullVersionString));
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.OpenSSLModulesDir));
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.OpenSSLCpuInfo));
            Assert.DoesNotThrow(() => Version.GetVersionString(VersionFormatType.TongsuoVersion));
        }

        /// <summary>
        /// 测试Version对象的Patch属性
        /// </summary>
        [Test]
        public void Version_Patch_ShouldReturnValidValueOrNull()
        {
            // Act
            var version = Version.Library;
            var patch = version.Patch;

            // Assert
            if (patch.HasValue)
            {
                Assert.That(patch.Value, Is.GreaterThanOrEqualTo('a'));
                Assert.That(patch.Value, Is.LessThanOrEqualTo('z'));
            }
        }

        /// <summary>
        /// 测试Version构造函数处理开发版本状态
        /// </summary>
        [Test]
        public void Version_DevelopmentStatus_ShouldBeRecognized()
        {
            // Arrange
            uint rawValue = 0x80500000; // Status = 0 (Development)

            // Act
            var version = new Version(rawValue);

            // Assert
            Assert.That(version.Status, Is.EqualTo(StatusType.Development));
        }

        /// <summary>
        /// 测试Version构造函数处理Beta版本状态
        /// </summary>
        [Test]
        public void Version_BetaStatus_ShouldBeRecognized()
        {
            // Arrange
            uint rawValue = 0x80500001; // Status = 1 (Beta)

            // Act
            var version = new Version(rawValue);

            // Assert
            Assert.That(version.Status, Is.EqualTo(StatusType.Beta));
        }

        /// <summary>
        /// 测试Version构造函数处理Release版本状态
        /// </summary>
        [Test]
        public void Version_ReleaseStatus_ShouldBeRecognized()
        {
            // Arrange
            uint rawValue = 0x8050000f; // Status = 0xf (Release)

            // Act
            var version = new Version(rawValue);

            // Assert
            Assert.That(version.Status, Is.EqualTo(StatusType.Release));
        }
    }
}
