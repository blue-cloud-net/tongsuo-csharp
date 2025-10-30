using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - 椭圆曲线算法部分
    /// </summary>
    public static partial class TongsuoCryptoNative
    {
        #region 椭圆曲线算法相关 (EC)

        [LibraryImport(LibraryName)]
        public static partial IntPtr EC_KEY_new();

        [LibraryImport(LibraryName)]
        public static partial void EC_KEY_free(IntPtr key);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EC_KEY_new_by_curve_name(int nid);

        [LibraryImport(LibraryName)]
        public static partial int EC_KEY_generate_key(IntPtr key);

        [LibraryImport(LibraryName)]
        public static partial int EC_KEY_set_group(IntPtr key, IntPtr group);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EC_KEY_get0_group(IntPtr key);

        [LibraryImport(LibraryName)]
        public static partial int EC_KEY_set_private_key(IntPtr key, IntPtr prv);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EC_KEY_get0_private_key(IntPtr key);

        [LibraryImport(LibraryName)]
        public static partial int EC_KEY_set_public_key(IntPtr key, IntPtr pub);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EC_KEY_get0_public_key(IntPtr key);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EC_GROUP_new_by_curve_name(int nid);

        [LibraryImport(LibraryName)]
        public static partial void EC_GROUP_free(IntPtr group);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EC_POINT_new(IntPtr group);

        [LibraryImport(LibraryName)]
        public static partial void EC_POINT_free(IntPtr point);

        [LibraryImport(LibraryName)]
        public static partial int EC_POINT_set_affine_coordinates_GFp(IntPtr group, IntPtr p, IntPtr x, IntPtr y, IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int EC_POINT_get_affine_coordinates_GFp(IntPtr group, IntPtr p, IntPtr x, IntPtr y, IntPtr ctx);

        [LibraryImport(LibraryName)]
        public static partial int ECDSA_sign(int type, IntPtr dgst, int dgstlen, IntPtr sig, out uint siglen, IntPtr eckey);

        [LibraryImport(LibraryName)]
        public static partial int ECDSA_verify(int type, IntPtr dgst, int dgstlen, IntPtr sig, int siglen, IntPtr eckey);

        [LibraryImport(LibraryName)]
        public static partial int ECDH_compute_key(byte[] @out, nuint outlen, IntPtr pubKey, IntPtr ecdh, IntPtr kdf);

        [LibraryImport(LibraryName)]
        public static partial IntPtr d2i_ECPrivateKey(ref IntPtr key, ref IntPtr inp, long len);

        [LibraryImport(LibraryName)]
        public static partial int i2d_ECPrivateKey(IntPtr key, ref IntPtr outp);

        [LibraryImport(LibraryName)]
        public static partial IntPtr o2i_ECPublicKey(ref IntPtr key, ref IntPtr inp, long len);

        [LibraryImport(LibraryName)]
        public static partial int i2o_ECPublicKey(IntPtr key, ref IntPtr outp);

        #endregion

        #region SM2/SM3/SM4 国密算法相关

        [LibraryImport(LibraryName)]
        public static partial int SM2_sign(int type, IntPtr dgst, int dgstlen, IntPtr sig, out uint siglen, IntPtr eckey);

        [LibraryImport(LibraryName)]
        public static partial int SM2_verify(int type, IntPtr dgst, int dgstlen, IntPtr sig, int siglen, IntPtr eckey);

        [LibraryImport(LibraryName)]
        public static partial int SM2_encrypt(IntPtr @in, nuint inlen, IntPtr @out, ref nuint outlen, IntPtr ecKey);

        [LibraryImport(LibraryName)]
        public static partial int SM2_decrypt(IntPtr @in, nuint inlen, IntPtr @out, ref nuint outlen, IntPtr ecKey);

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sm4_ecb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sm4_cbc();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sm4_cfb128();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sm4_ofb();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sm4_ctr();

        [LibraryImport(LibraryName)]
        public static partial IntPtr EVP_sm4_gcm();

        #endregion
    }
}
