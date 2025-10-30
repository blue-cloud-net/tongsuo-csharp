// using System;
// using System.Text;
// using NUnit.Framework;
// using TongsuoCrypto.Core;

// namespace TongsuoCrypto.Tests
// {
//     /// <summary>
//     /// SM3哈希算法单元测试
//     /// </summary>
//     [TestFixture]
//     public class Sm3HashTests
//     {
//         /// <summary>
//         /// 测试SM3哈希输出大小
//         /// </summary>
//         [Test]
//         public void HashSize_ShouldBe256Bits()
//         {
//             using (var sm3 = new Sm3Hash())
//             {
//                 Assert.That(sm3.HashSize, Is.EqualTo(256));
//             }
//         }

//         /// <summary>
//         /// 测试空字符串的SM3哈希
//         /// 标准测试向量：空字符串的SM3哈希值
//         /// </summary>
//         [Test]
//         public void ComputeHash_EmptyString_ReturnsExpectedHash()
//         {
//             // Arrange
//             byte[] data = Array.Empty<byte>();
//             // 空字符串的SM3哈希值（标准测试向量）
//             string expectedHash = "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b";

//             // Act
//             byte[] hash = Sm3Hash.HashData(data);
//             string actualHash = BitConverter.ToString(hash).Replace("-", "").ToLower();

//             // Assert
//             Assert.That(actualHash, Is.EqualTo(expectedHash));
//             Assert.That(hash.Length, Is.EqualTo(32)); // SM3输出32字节
//         }

//         /// <summary>
//         /// 测试标准测试向量 "abc"
//         /// 这是SM3算法的标准测试用例
//         /// </summary>
//         [Test]
//         public void ComputeHash_StandardTestVector_Abc_ReturnsExpectedHash()
//         {
//             // Arrange
//             byte[] data = Encoding.UTF8.GetBytes("abc");
//             // "abc"的SM3哈希值（标准测试向量）
//             string expectedHash = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0";

//             // Act
//             byte[] hash = Sm3Hash.HashData(data);
//             string actualHash = BitConverter.ToString(hash).Replace("-", "").ToLower();

//             // Assert
//             Assert.That(actualHash, Is.EqualTo(expectedHash));
//         }

//         /// <summary>
//         /// 测试标准测试向量 "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"
//         /// </summary>
//         [Test]
//         public void ComputeHash_StandardTestVector_LongString_ReturnsExpectedHash()
//         {
//             // Arrange
//             byte[] data = Encoding.UTF8.GetBytes("abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd");
//             // 标准测试向量的预期哈希值
//             string expectedHash = "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732";

//             // Act
//             byte[] hash = Sm3Hash.HashData(data);
//             string actualHash = BitConverter.ToString(hash).Replace("-", "").ToLower();

//             // Assert
//             Assert.That(actualHash, Is.EqualTo(expectedHash));
//         }

//         /// <summary>
//         /// 测试中文字符串哈希
//         /// </summary>
//         [Test]
//         public void ComputeHash_ChineseString_ReturnsValidHash()
//         {
//             // Arrange
//             byte[] data = Encoding.UTF8.GetBytes("你好，世界！");

//             // Act
//             byte[] hash = Sm3Hash.HashData(data);

//             // Assert
//             Assert.That(hash, Is.Not.Null);
//             Assert.That(hash.Length, Is.EqualTo(32));
//             // 验证不是全零
//             Assert.That(hash, Is.Not.All.EqualTo(0));
//         }

//         /// <summary>
//         /// 测试静态方法ComputeHash
//         /// </summary>
//         [Test]
//         public void ComputeHash_StaticMethod_ReturnsValidHash()
//         {
//             // Arrange
//             string input = "Hello Tongsuo SM3!";
//             byte[] data = Encoding.UTF8.GetBytes(input);

//             // Act
//             byte[] hash = Sm3Hash.HashData(data);

//             // Assert
//             Assert.That(hash, Is.Not.Null);
//             Assert.That(hash.Length, Is.EqualTo(32));
//         }

//         /// <summary>
//         /// 测试实例方法ComputeHash
//         /// </summary>
//         [Test]
//         public void ComputeHash_InstanceMethod_ReturnsValidHash()
//         {
//             // Arrange
//             string input = "Test with instance method";
//             byte[] data = Encoding.UTF8.GetBytes(input);

//             // Act
//             byte[] hash;
//             using (var sm3 = new Sm3Hash())
//             {
//                 hash = sm3.ComputeHash(data);
//             }

//             // Assert
//             Assert.That(hash, Is.Not.Null);
//             Assert.That(hash.Length, Is.EqualTo(32));
//         }

//         /// <summary>
//         /// 测试带偏移量和计数的ComputeHash方法
//         /// </summary>
//         [Test]
//         public void ComputeHash_WithOffsetAndCount_ReturnsExpectedHash()
//         {
//             // Arrange
//             string fullInput = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
//             byte[] data = Encoding.UTF8.GetBytes(fullInput);
            
//             // 提取子字符串 "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
//             int offset = 10;
//             int count = 26;
//             string subInput = fullInput.Substring(offset, count);
//             byte[] subData = Encoding.UTF8.GetBytes(subInput);

//             // Act
//             byte[] hashWithOffset = Sm3Hash.HashData(data, offset, count);
//             byte[] hashDirect = Sm3Hash.HashData(subData);

//             // Assert
//             Assert.That(hashWithOffset, Is.EqualTo(hashDirect));
//         }

//         /// <summary>
//         /// 测试多次调用Initialize方法
//         /// </summary>
//         [Test]
//         public void Initialize_CalledMultipleTimes_WorksCorrectly()
//         {
//             // Arrange
//             byte[] data = Encoding.UTF8.GetBytes("abc");
//             string expectedHash = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0";

//             // Act & Assert
//             using (var sm3 = new Sm3Hash())
//             {
//                 // 第一次计算
//                 byte[] hash1 = sm3.ComputeHash(data);
//                 string actualHash1 = BitConverter.ToString(hash1).Replace("-", "").ToLower();
//                 Assert.That(actualHash1, Is.EqualTo(expectedHash));

//                 // 重新初始化并再次计算
//                 sm3.Initialize();
//                 byte[] hash2 = sm3.ComputeHash(data);
//                 string actualHash2 = BitConverter.ToString(hash2).Replace("-", "").ToLower();
//                 Assert.That(actualHash2, Is.EqualTo(expectedHash));

//                 // 两次计算结果应该相同
//                 Assert.That(hash1, Is.EqualTo(hash2));
//             }
//         }

//         /// <summary>
//         /// 测试相同输入产生相同哈希
//         /// </summary>
//         [Test]
//         public void ComputeHash_SameInput_ProducesSameHash()
//         {
//             // Arrange
//             byte[] data = Encoding.UTF8.GetBytes("Consistency test");

//             // Act
//             byte[] hash1 = Sm3Hash.HashData(data);
//             byte[] hash2 = Sm3Hash.HashData(data);

//             // Assert
//             Assert.That(hash1, Is.EqualTo(hash2));
//         }

//         /// <summary>
//         /// 测试不同输入产生不同哈希
//         /// </summary>
//         [Test]
//         public void ComputeHash_DifferentInputs_ProduceDifferentHashes()
//         {
//             // Arrange
//             byte[] data1 = Encoding.UTF8.GetBytes("Input 1");
//             byte[] data2 = Encoding.UTF8.GetBytes("Input 2");

//             // Act
//             byte[] hash1 = Sm3Hash.HashData(data1);
//             byte[] hash2 = Sm3Hash.HashData(data2);

//             // Assert
//             Assert.That(hash1, Is.Not.EqualTo(hash2));
//         }

//         /// <summary>
//         /// 测试空数组输入
//         /// </summary>
//         [Test]
//         public void ComputeHash_NullInput_ThrowsArgumentNullException()
//         {
//             // Act & Assert
//             Assert.Throws<ArgumentNullException>(() => Sm3Hash.HashData(null!));
//         }

//         /// <summary>
//         /// 测试Dispose后使用抛出异常
//         /// </summary>
//         [Test]
//         public void ComputeHash_AfterDispose_ThrowsObjectDisposedException()
//         {
//             // Arrange
//             var sm3 = new Sm3Hash();
//             byte[] data = Encoding.UTF8.GetBytes("test");
//             sm3.Dispose();

//             // Act & Assert
//             Assert.Throws<ObjectDisposedException>(() => sm3.ComputeHash(data));
//         }

//         /// <summary>
//         /// 测试大数据量哈希计算
//         /// </summary>
//         [Test]
//         public void ComputeHash_LargeData_ReturnsValidHash()
//         {
//             // Arrange
//             byte[] data = new byte[1024 * 1024]; // 1 MB
//             new Random(42).NextBytes(data); // 使用固定种子生成可重复的随机数据

//             // Act
//             byte[] hash = Sm3Hash.HashData(data);

//             // Assert
//             Assert.That(hash, Is.Not.Null);
//             Assert.That(hash.Length, Is.EqualTo(32));
//             Assert.That(hash, Is.Not.All.EqualTo(0));
//         }

//         /// <summary>
//         /// 测试数字字符串哈希
//         /// </summary>
//         [Test]
//         public void ComputeHash_NumericString_ReturnsValidHash()
//         {
//             // Arrange
//             byte[] data = Encoding.UTF8.GetBytes("0123456789");

//             // Act
//             byte[] hash = Sm3Hash.HashData(data);

//             // Assert
//             Assert.That(hash, Is.Not.Null);
//             Assert.That(hash.Length, Is.EqualTo(32));
//         }

//         /// <summary>
//         /// 测试特殊字符哈希
//         /// </summary>
//         [Test]
//         public void ComputeHash_SpecialCharacters_ReturnsValidHash()
//         {
//             // Arrange
//             byte[] data = Encoding.UTF8.GetBytes("!@#$%^&*()_+-=[]{}|;:',.<>?/`~");

//             // Act
//             byte[] hash = Sm3Hash.HashData(data);

//             // Assert
//             Assert.That(hash, Is.Not.Null);
//             Assert.That(hash.Length, Is.EqualTo(32));
//         }

//         /// <summary>
//         /// 测试偏移量超出范围
//         /// </summary>
//         [Test]
//         public void ComputeHash_OffsetOutOfRange_ThrowsArgumentOutOfRangeException()
//         {
//             // Arrange
//             byte[] data = Encoding.UTF8.GetBytes("test");

//             // Act & Assert
//             Assert.Throws<ArgumentOutOfRangeException>(() => Sm3Hash.HashData(data, -1, 2));
//             Assert.Throws<ArgumentOutOfRangeException>(() => Sm3Hash.HashData(data, 10, 2));
//         }

//         /// <summary>
//         /// 测试计数超出范围
//         /// </summary>
//         [Test]
//         public void ComputeHash_CountOutOfRange_ThrowsArgumentOutOfRangeException()
//         {
//             // Arrange
//             byte[] data = Encoding.UTF8.GetBytes("test");

//             // Act & Assert
//             Assert.Throws<ArgumentOutOfRangeException>(() => Sm3Hash.HashData(data, 0, -1));
//             Assert.Throws<ArgumentOutOfRangeException>(() => Sm3Hash.HashData(data, 0, 10));
//         }

//         /// <summary>
//         /// 测试使用using语句正确释放资源
//         /// </summary>
//         [Test]
//         public void Dispose_WithUsingStatement_DisposesCorrectly()
//         {
//             // Arrange
//             byte[] data = Encoding.UTF8.GetBytes("test");
//             byte[] hash;

//             // Act
//             using (var sm3 = new Sm3Hash())
//             {
//                 hash = sm3.ComputeHash(data);
//             }

//             // Assert
//             Assert.That(hash, Is.Not.Null);
//             Assert.That(hash.Length, Is.EqualTo(32));
//         }
//     }
// }
