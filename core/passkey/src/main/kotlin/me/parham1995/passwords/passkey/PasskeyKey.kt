package me.parham1995.passwords.passkey

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.sec.ECPrivateKey
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator
import org.bouncycastle.crypto.params.AsymmetricKeyParameter
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.crypto.signers.RSADigestSigner
import org.bouncycastle.crypto.util.PrivateKeyFactory
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
import org.bouncycastle.math.ec.FixedPointCombMultiplier
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

/** The COSE algorithms gopass supports, by their COSE identifier. */
enum class CoseAlgorithm(
    val id: Int,
) {
    ES256(-7),
    EdDSA(-8),
    RS256(-257),
    ;

    companion object {
        fun of(id: Int): CoseAlgorithm? = entries.firstOrNull { it.id == id }
    }
}

/**
 * The private key of a passkey, as gopass stores it: a PKCS#8 structure for
 * an ECDSA P-256, Ed25519 or RSA (2048 bits or more) key.
 *
 * BouncyCastle's lightweight API, not the JCA: Android's own "BC" provider is
 * a cut-down copy, and the JVM tests and the phone must sign the same way.
 */
class PasskeyKey private constructor(
    private val private: AsymmetricKeyParameter,
    val algorithm: CoseAlgorithm,
) {
    /**
     * The PKCS#8 encoding, as stored in the `key` member, in the form Go's
     * `x509.MarshalPKCS8PrivateKey` writes: no curve repeated inside an EC
     * key, no public key beside an Ed25519 seed. Both forms read anywhere,
     * but this one makes a line the same whichever side wrote it.
     */
    fun pkcs8(): ByteArray =
        when (val key = private) {
            is ECPrivateKeyParameters ->
                PrivateKeyInfo(
                    AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, SECObjectIdentifiers.secp256r1),
                    ECPrivateKey(P256_BITS, key.d, DERBitString(publicPoint(key).getEncoded(false)), null),
                ).encoded
            is Ed25519PrivateKeyParameters ->
                PrivateKeyInfo(AlgorithmIdentifier(ID_ED25519), DEROctetString(key.encoded)).encoded
            else -> PrivateKeyInfoFactory.createPrivateKeyInfo(key).encoded
        }

    /** The public key as a DER SubjectPublicKeyInfo, the `publicKey` of a registration response. */
    fun publicKeyDer(): ByteArray = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(publicParameters()).encoded

    /** The public key as a COSE_Key, for the attested credential data. */
    fun coseKey(): ByteArray {
        val kty = Cbor.int(COSE_KTY)
        val alg = Cbor.int(COSE_ALG)
        val p1 = Cbor.int(-1)
        val p2 = Cbor.int(-2)
        val p3 = Cbor.int(-3)
        return when (val key = private) {
            is ECPrivateKeyParameters -> {
                val point = publicPoint(key)
                Cbor.map(
                    kty to Cbor.int(KTY_EC2),
                    alg to Cbor.int(algorithm.id.toLong()),
                    p1 to Cbor.int(CRV_P256),
                    p2 to Cbor.bytes(point.affineXCoord.getEncoded()),
                    p3 to Cbor.bytes(point.affineYCoord.getEncoded()),
                )
            }
            is Ed25519PrivateKeyParameters ->
                Cbor.map(
                    kty to Cbor.int(KTY_OKP),
                    alg to Cbor.int(algorithm.id.toLong()),
                    p1 to Cbor.int(CRV_ED25519),
                    p2 to Cbor.bytes(key.generatePublicKey().encoded),
                )
            is RSAPrivateCrtKeyParameters ->
                Cbor.map(
                    kty to Cbor.int(KTY_RSA),
                    alg to Cbor.int(algorithm.id.toLong()),
                    p1 to Cbor.bytes(unsigned(key.modulus)),
                    p2 to Cbor.bytes(unsigned(key.publicExponent)),
                )
            else -> throw PasskeyException("unsupported key")
        }
    }

    /** The assertion signature over [data]: ECDSA as DER, Ed25519 raw, RSA PKCS#1 v1.5. */
    fun sign(data: ByteArray): ByteArray =
        when (val key = private) {
            is ECPrivateKeyParameters -> {
                val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
                signer.init(true, key)
                val (r, s) = signer.generateSignature(MessageDigest.getInstance("SHA-256").digest(data))
                DERSequence(arrayOf(ASN1Integer(r), ASN1Integer(s))).encoded
            }
            is Ed25519PrivateKeyParameters ->
                Ed25519Signer().run {
                    init(true, key)
                    update(data, 0, data.size)
                    generateSignature()
                }
            is RSAPrivateCrtKeyParameters ->
                RSADigestSigner(SHA256Digest()).run {
                    init(true, key)
                    update(data, 0, data.size)
                    generateSignature()
                }
            else -> throw PasskeyException("unsupported key")
        }

    private fun publicParameters(): AsymmetricKeyParameter =
        when (val key = private) {
            is ECPrivateKeyParameters -> ECPublicKeyParameters(publicPoint(key), key.parameters)
            is Ed25519PrivateKeyParameters -> key.generatePublicKey()
            is RSAPrivateCrtKeyParameters -> RSAKeyParameters(false, key.modulus, key.publicExponent)
            else -> throw PasskeyException("unsupported key")
        }

    private fun publicPoint(key: ECPrivateKeyParameters) =
        FixedPointCombMultiplier().multiply(key.parameters.g, key.d).normalize()

    companion object {
        private const val COSE_KTY = 1L
        private const val COSE_ALG = 3L
        private const val KTY_OKP = 1L
        private const val KTY_EC2 = 2L
        private const val KTY_RSA = 3L
        private const val CRV_P256 = 1L
        private const val CRV_ED25519 = 6L
        private const val RSA_BITS = 2048
        private const val P256_BITS = 256

        /** RFC 8410's id-Ed25519; BouncyCastle keeps its constant in an internal package. */
        private val ID_ED25519 = ASN1ObjectIdentifier("1.3.101.112")
        private val RSA_EXPONENT = BigInteger.valueOf(65537)

        private val p256 = CustomNamedCurves.getByName("P-256")
        private val p256Domain = ECNamedDomainParameters(SECObjectIdentifiers.secp256r1, p256)

        fun generate(
            algorithm: CoseAlgorithm,
            random: SecureRandom = SecureRandom(),
        ): PasskeyKey {
            val pair: AsymmetricCipherKeyPair =
                when (algorithm) {
                    CoseAlgorithm.ES256 ->
                        ECKeyPairGenerator()
                            .apply { init(ECKeyGenerationParameters(p256Domain, random)) }
                            .generateKeyPair()
                    CoseAlgorithm.EdDSA ->
                        Ed25519KeyPairGenerator()
                            .apply { init(Ed25519KeyGenerationParameters(random)) }
                            .generateKeyPair()
                    CoseAlgorithm.RS256 ->
                        RSAKeyPairGenerator()
                            .apply { init(RSAKeyGenerationParameters(RSA_EXPONENT, random, RSA_BITS, RSA_CERTAINTY)) }
                            .generateKeyPair()
                }
            return PasskeyKey(pair.private, algorithm)
        }

        /** Reads a PKCS#8 private key; refuses curves, sizes and types gopass would refuse. */
        fun parse(pkcs8: ByteArray): PasskeyKey {
            val key =
                try {
                    PrivateKeyFactory.createKey(pkcs8)
                } catch (e: Exception) {
                    throw PasskeyException("failed to parse PKCS#8 private key", e)
                }
            val algorithm =
                when (key) {
                    is ECPrivateKeyParameters -> {
                        val params = key.parameters
                        if (params.curve != p256.curve || params.g != p256.g || params.n != p256.n) {
                            throw PasskeyException("only the P-256 curve is supported for ECDSA")
                        }
                        CoseAlgorithm.ES256
                    }
                    is Ed25519PrivateKeyParameters -> CoseAlgorithm.EdDSA
                    is RSAPrivateCrtKeyParameters -> {
                        val e = key.publicExponent
                        if (key.modulus.bitLength() < RSA_BITS) throw PasskeyException("RSA keys need $RSA_BITS bits")
                        if (e < BigInteger.valueOf(3) || !e.testBit(0) || e.bitLength() > Int.SIZE_BITS - 1) {
                            throw PasskeyException("invalid RSA public exponent")
                        }
                        CoseAlgorithm.RS256
                    }
                    else -> throw PasskeyException("unsupported key type ${key::class.simpleName}")
                }
            return PasskeyKey(key, algorithm)
        }

        private const val RSA_CERTAINTY = 100

        /** Big-endian without the sign byte, as Go's `big.Int.Bytes`. */
        private fun unsigned(value: BigInteger): ByteArray {
            val bytes = value.toByteArray()
            return if (bytes.size > 1 && bytes[0] == 0.toByte()) bytes.copyOfRange(1, bytes.size) else bytes
        }
    }
}
