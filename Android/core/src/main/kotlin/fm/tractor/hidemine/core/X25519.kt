package fm.tractor.hidemine.core

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters

/**
 * CryptoKit's `Curve25519.KeyAgreement`, on BouncyCastle: keys are the raw 32-byte RFC 7748
 * encodings (`rawRepresentation`). Any 32 bytes are a private key (they are clamped when used)
 * and any 32 bytes are a public key, as in CryptoKit.
 */
object X25519 {
    const val keySize = 32

    /** A new random private key. */
    fun generatePrivateKey(): ByteArray = SecureRandom.data(keySize)

    /** The public key of a private key. Throws `IncorrectKeySize` unless it is 32 bytes. */
    fun publicKey(privateKey: ByteArray): ByteArray {
        if (privateKey.size != keySize) throw CryptoException.IncorrectKeySize()
        return X25519PrivateKeyParameters(privateKey, 0).generatePublicKey().encoded
    }

    /**
     * `sharedSecretFromKeyAgreement(with:)`. Throws `IncorrectKeySize` for a key that is not 32
     * bytes, and `KeyAgreementFailed` for an all-zero result (a low-order public key), which
     * CryptoKit refuses as well.
     */
    fun sharedSecret(privateKey: ByteArray, publicKey: ByteArray): ByteArray {
        if (privateKey.size != keySize || publicKey.size != keySize) throw CryptoException.IncorrectKeySize()
        val agreement = X25519Agreement()
        agreement.init(X25519PrivateKeyParameters(privateKey, 0))
        val secret = ByteArray(agreement.agreementSize)
        try {
            agreement.calculateAgreement(X25519PublicKeyParameters(publicKey, 0), secret, 0)
        } catch (e: IllegalStateException) {
            // BouncyCastle refuses the all-zero secret itself.
            throw CryptoException.KeyAgreementFailed()
        }
        if (secret.all { it == 0.toByte() }) throw CryptoException.KeyAgreementFailed()
        return secret
    }
}
