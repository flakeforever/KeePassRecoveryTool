package com.recovery

import app.keemobile.kotpass.database.Credentials
import app.keemobile.kotpass.database.KeePassDatabase
import app.keemobile.kotpass.database.decode
import app.keemobile.kotpass.database.encode
import app.keemobile.kotpass.cryptography.EncryptedValue
import okio.buffer
import okio.source
import okio.sink
import picocli.CommandLine
import picocli.CommandLine.Command
import picocli.CommandLine.Option
import picocli.CommandLine.Parameters
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.Callable
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.system.exitProcess

@Command(name = "kdbx-recover", mixinStandardHelpOptions = true, version = ["1.0"],
        description = ["Decrypts KeePass databases by simulating Challenge-Response and removing it."])
class KeePassRecoveryMain : Callable<Int> {

    @Parameters(index = "0", description = ["The input KDBX file."])
    private lateinit var inputFile: File

    @Parameters(index = "1", description = ["The output KDBX file."])
    private lateinit var outputFile: File

    @Option(names = ["-p", "--pass"], description = ["Master password."])
    private var password = ""

    @Option(names = ["-s", "--seed"], description = ["Secret C-R seed (Hex string)."], required = true)
    private lateinit var hexSeed: String

    override fun call(): Int {
        println("Processing: ${inputFile.name}")

        val seed = hexToBytes(hexSeed)
        val challenge = extractChallenge(inputFile)
        
        println("Extracted Challenge: ${bytesToHex(challenge)}")
        
        val response = hmacSha1(challenge, seed)
        println("Simulated C-R Response: ${bytesToHex(response)}")

        // Unlock database
        val passValue = EncryptedValue.fromString(password)
        val credentials = if (response.isNotEmpty()) {
            Credentials.from(passValue, response)
        } else {
            Credentials.from(passValue)
        }

        return try {
            val db = KeePassDatabase.decode(
                FileInputStream(inputFile),
                credentials,
                kdfProvider = PureJavaKdfProvider()
            )
            
            println("Database unlocked successfully!")
            
            // Save without C-R (Only use password)
            val newCredentials = Credentials.from(passValue)
            val newDb = when (db) {
                is KeePassDatabase.Ver3x -> db.copy(credentials = newCredentials)
                is KeePassDatabase.Ver4x -> db.copy(credentials = newCredentials)
                else -> throw Exception("Unsupported database version: ${db.javaClass.name}")
            }
            
            newDb.encode(
                FileOutputStream(outputFile),
                kdfProvider = PureJavaKdfProvider()
            )

            println("Saved new database to: ${outputFile.absolutePath}")
            println("Note: Hardware Key (C-R) requirement has been removed.")
            0
        } catch (e: Exception) {
            System.err.println("Unlock failed. Check password and seed.")
            e.printStackTrace()
            1
        }
    }

    private fun extractChallenge(file: File): ByteArray {
        FileInputStream(file).use { fis ->
            val dis = java.io.DataInputStream(fis)
            val magicAndVersion = ByteArray(12)
            dis.readFully(magicAndVersion)

            val isKdbx4 = magicAndVersion[4] == 0x67.toByte()
            val bb = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)

            var masterSeed: ByteArray? = null
            var transformSeed: ByteArray? = null
            var kdfParameters: ByteArray? = null

            while (true) {
                val fieldId = dis.read()
                if (fieldId == -1 || fieldId == 0) break

                val len: Int
                if (isKdbx4) {
                    val lBuf = ByteArray(4)
                    dis.readFully(lBuf)
                    bb.clear(); bb.put(lBuf); bb.flip()
                    len = bb.int
                } else {
                    val lBuf = ByteArray(2)
                    dis.readFully(lBuf)
                    bb.clear(); bb.put(lBuf); bb.putShort(0); bb.flip()
                    len = bb.short.toInt() and 0xFFFF
                }

                val data = ByteArray(len)
                dis.readFully(data)

                if (fieldId == 4) masterSeed = data
                if (fieldId == 5) transformSeed = data
                if (fieldId == 11) kdfParameters = data
            }

            if (isKdbx4 && kdfParameters != null) {
                val challenge = extractYubikeyChallengeFromCustomData(kdfParameters, "S")
                if (challenge != null) return challenge
            } else if (!isKdbx4 && transformSeed != null) {
                return transformSeed
            }

            return masterSeed ?: throw Exception("Challenge not found in Header")
        }
    }

    private fun extractYubikeyChallengeFromCustomData(data: ByteArray, targetKey: String): ByteArray? {
        try {
            val bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
            bb.short // Skip Version
            while (bb.hasRemaining()) {
                val type = bb.get().toInt() and 0xFF
                if (type == 0) break

                val keyLen = bb.int
                val keyBytes = ByteArray(keyLen)
                bb.get(keyBytes)
                val keyStr = String(keyBytes, Charsets.UTF_8)

                val valLen = bb.int
                if (keyStr == targetKey) {
                    val valBytes = ByteArray(valLen)
                    bb.get(valBytes)
                    return valBytes
                } else {
                    bb.position(bb.position() + valLen)
                }
            }
        } catch (e: Exception) {
            e.printStackTrace()
        }
        return null
    }

    private fun hmacSha1(data: ByteArray, key: ByteArray): ByteArray {
        val signingKey = SecretKeySpec(key, "HmacSHA1")
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(signingKey)
        return mac.doFinal(data)
    }

    private fun hexToBytes(s: String): ByteArray {
        val len = s.length
        val data = ByteArray(len / 2)
        var i = 0
        while (i < len) {
            data[i / 2] = ((Character.digit(s[i], 16) shl 4) + Character.digit(s[i + 1], 16)).toByte()
            i += 2
        }
        return data
    }

    private fun bytesToHex(bytes: ByteArray): String {
        return bytes.joinToString("") { "%02x".format(it) }
    }

    companion object {
        @JvmStatic
        fun main(args: Array<String>) {
            exitProcess(CommandLine(KeePassRecoveryMain()).execute(*args))
        }
    }
}
