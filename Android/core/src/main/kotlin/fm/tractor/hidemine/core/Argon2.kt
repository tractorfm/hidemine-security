package fm.tractor.hidemine.core

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/**
 * Argon2id v1.3 with the secret (K) and associated data (X) inputs.
 *
 * The app uses the native build of the reference C code (`:argon2`, `NativeArgon2`), which is
 * what the iOS app runs; the JVM tests use BouncyCastle, which gives the same output.
 */
interface Argon2 {
    fun argon2id(
        password: ByteArray, salt: ByteArray, secret: ByteArray, associatedData: ByteArray,
        parameters: KDFParameters, outputLength: Int,
    ): ByteArray
}

/** BouncyCastle's Argon2id, for the JVM. */
object BouncyCastleArgon2 : Argon2 {
    override fun argon2id(
        password: ByteArray, salt: ByteArray, secret: ByteArray, associatedData: ByteArray,
        parameters: KDFParameters, outputLength: Int,
    ): ByteArray {
        val builder = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withSalt(salt)
            .withMemoryAsKB(parameters.memoryKiB)
            .withIterations(parameters.iterations)
            .withParallelism(parameters.parallelism)
        if (secret.isNotEmpty()) builder.withSecret(secret)
        if (associatedData.isNotEmpty()) builder.withAdditional(associatedData)
        val generator = Argon2BytesGenerator()
        generator.init(builder.build())
        val output = ByteArray(outputLength)
        generator.generateBytes(password, output)
        return output
    }
}
