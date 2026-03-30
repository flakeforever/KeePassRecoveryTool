package com.recovery

import app.keemobile.kotpass.database.header.KdfParameters
import app.keemobile.kotpass.cryptography.format.KdfProvider
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import java.security.MessageDigest

class PureJavaKdfProvider : KdfProvider {

    override fun transformKey(kdfParameters: KdfParameters, compositeKey: ByteArray): ByteArray {
        return when (kdfParameters) {
            is KdfParameters.Argon2 -> {
                val type = if (kdfParameters.variant == KdfParameters.Argon2.Variant.Argon2d)
                    Argon2Parameters.ARGON2_d else Argon2Parameters.ARGON2_id
                
                val memoryKiB = (kdfParameters.memory / 1024uL).toInt()
                val iterations = kdfParameters.iterations.toInt()
                val parallelism = kdfParameters.parallelism.toInt()
                val version = if (kdfParameters.version == 19u) Argon2Parameters.ARGON2_VERSION_13 else Argon2Parameters.ARGON2_VERSION_10

                val builder = Argon2Parameters.Builder(type)
                    .withVersion(version)
                    .withIterations(iterations)
                    .withMemoryAsKB(memoryKiB)
                    .withParallelism(parallelism)
                    .withSalt(kdfParameters.salt.toByteArray())

                val generator = Argon2BytesGenerator()
                generator.init(builder.build())

                val result = ByteArray(32)
                generator.generateBytes(compositeKey, result, 0, result.size)
                result
            }
            is KdfParameters.Aes -> {
                transformAesKey(compositeKey, kdfParameters.seed.toByteArray(), kdfParameters.rounds)
            }
        }
    }

    private fun transformAesKey(key: ByteArray, seed: ByteArray, rounds: ULong): ByteArray {
        val bytes = key.copyOf()
        try {
            val cipher = Cipher.getInstance("AES/ECB/NoPadding")
            val keySpec = SecretKeySpec(seed, "AES")
            cipher.init(Cipher.ENCRYPT_MODE, keySpec)

            repeat(rounds.toInt()) {
                cipher.update(bytes, 0, 16, bytes, 0)
                cipher.update(bytes, 16, 16, bytes, 16)
            }
            
            val digest = MessageDigest.getInstance("SHA-256")
            return digest.digest(bytes)
        } finally {
            bytes.fill(0)
        }
    }
}
