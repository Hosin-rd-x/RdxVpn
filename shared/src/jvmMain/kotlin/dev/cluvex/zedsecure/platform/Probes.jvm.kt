package dev.cluvex.zedsecure.platform

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.bouncycastle.crypto.digests.Blake2sDigest
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.util.Base64

/**
 * 3.8.27-beta.2: protocol-level pings for UDP protocols that no TCP connect can time.
 *
 * WireGuard: a real handshake initiation (Noise IK, the same 148-byte packet the
 * client sends first). The server answers only when it knows our key, so the round
 * trip is the true distance to the WireGuard service, not a guess from another port.
 */
internal object WgHandshake {
    private val CONSTRUCTION = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".toByteArray()
    private val IDENTIFIER = "WireGuard v1 zx2c4 Jason@zx2c4.com".toByteArray()
    private val LABEL_MAC1 = "mac1----".toByteArray()

    /** Same TAI64N base as wireguard-go, so a later real handshake always carries a newer timestamp. */
    private const val TAI64_BASE = 0x400000000000000aL

    fun hash(vararg parts: ByteArray): ByteArray {
        val d = Blake2sDigest(256)
        parts.forEach { d.update(it, 0, it.size) }
        return ByteArray(32).also { d.doFinal(it, 0) }
    }

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val m = HMac(Blake2sDigest(256))
        m.init(KeyParameter(key))
        m.update(data, 0, data.size)
        return ByteArray(32).also { m.doFinal(it, 0) }
    }

    private fun kdf(chain: ByteArray, input: ByteArray, n: Int): List<ByteArray> {
        val t0 = hmac(chain, input)
        var prev = ByteArray(0)
        return (1..n).map { i ->
            prev = hmac(t0, prev + byteArrayOf(i.toByte()))
            prev
        }
    }

    private fun aead(key: ByteArray, plain: ByteArray, ad: ByteArray): ByteArray {
        val c = ChaCha20Poly1305()
        c.init(true, AEADParameters(KeyParameter(key), 128, ByteArray(12), ad))
        val out = ByteArray(c.getOutputSize(plain.size))
        val n = c.processBytes(plain, 0, plain.size, out, 0)
        c.doFinal(out, n)
        return out
    }

    private fun dh(priv: X25519PrivateKeyParameters, pub: ByteArray): ByteArray =
        ByteArray(32).also { priv.generateSecret(X25519PublicKeyParameters(pub, 0), it, 0) }

    fun timestamp(nowMillis: Long): ByteArray =
        ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
            .putLong(TAI64_BASE + nowMillis / 1000)
            .putInt(((nowMillis % 1000) * 1_000_000).toInt())
            .array()

    /** The first handshake message (type 1), mac1 filled, mac2 zero. */
    fun initiation(
        staticPrivate: ByteArray,
        peerPublic: ByteArray,
        ephemeral: X25519PrivateKeyParameters,
        timestamp: ByteArray,
        senderIndex: Int,
        reserved: ByteArray? = null,
    ): ByteArray {
        val static = X25519PrivateKeyParameters(staticPrivate, 0)
        val staticPub = static.generatePublicKey().encoded
        var c = hash(CONSTRUCTION)
        var h = hash(c, IDENTIFIER)
        h = hash(h, peerPublic)
        val ePub = ephemeral.generatePublicKey().encoded
        c = kdf(c, ePub, 1)[0]
        h = hash(h, ePub)
        var ck = kdf(c, dh(ephemeral, peerPublic), 2)
        c = ck[0]
        val encStatic = aead(ck[1], staticPub, h)
        h = hash(h, encStatic)
        ck = kdf(c, dh(static, peerPublic), 2)
        val encTime = aead(ck[1], timestamp, h)

        val msg = ByteBuffer.allocate(116).order(ByteOrder.LITTLE_ENDIAN)
        msg.put(1)
        msg.put(ByteArray(3).also { r -> reserved?.take(3)?.forEachIndexed { i, b -> r[i] = b } })
        msg.putInt(senderIndex)
        msg.put(ePub).put(encStatic).put(encTime)
        val body = msg.array()
        val macKey = hash(LABEL_MAC1, peerPublic)
        val mac = Blake2sDigest(macKey, 16, null, null)
        mac.update(body, 0, body.size)
        val mac1 = ByteArray(16).also { mac.doFinal(it, 0) }
        return body + mac1 + ByteArray(16)
    }
}

private fun decodeKey(b64: String): ByteArray? =
    runCatching { Base64.getDecoder().decode(b64.trim()) }.getOrNull()?.takeIf { it.size == 32 }

private fun reservedBytes(text: String?): ByteArray? {
    val t = text?.trim()?.takeIf { it.isNotEmpty() } ?: return null
    if (',' in t) {
        val parts = t.split(',').mapNotNull { it.trim().toIntOrNull() }
        return parts.takeIf { it.size == 3 }?.map { it.toByte() }?.toByteArray()
    }
    return runCatching { Base64.getDecoder().decode(t) }.getOrNull()?.takeIf { it.size == 3 }
}

internal actual suspend fun wireguardHandshakeMillis(
    host: String,
    port: Int,
    privateKey: String,
    peerPublicKey: String,
    reserved: String?,
    timeoutMs: Int,
): Long = withContext(Dispatchers.IO) {
    val priv = decodeKey(privateKey) ?: return@withContext -1L
    val peer = decodeKey(peerPublicKey) ?: return@withContext -1L
    val target = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return@withContext -1L
    val random = SecureRandom()
    val sender = random.nextInt()
    DatagramSocket().use { socket ->
        socket.soTimeout = timeoutMs.coerceIn(300, 10_000)
        val buffer = ByteArray(256)
        // Two tries: one lost UDP packet should not read as a dead server.
        repeat(2) {
            val packet = runCatching {
                WgHandshake.initiation(
                    priv, peer, X25519PrivateKeyParameters(random),
                    WgHandshake.timestamp(System.currentTimeMillis()), sender, reservedBytes(reserved),
                )
            }.getOrNull() ?: return@withContext -1L
            val start = System.nanoTime()
            runCatching { socket.send(DatagramPacket(packet, packet.size, InetSocketAddress(target, port))) }
                .onFailure { return@withContext -1L }
            val deadline = start + socket.soTimeout * 1_000_000L
            while (System.nanoTime() < deadline) {
                val reply = DatagramPacket(buffer, buffer.size)
                val got = runCatching { socket.receive(reply); true }.getOrDefault(false)
                if (!got) break
                // Type 2 = handshake response, type 3 = cookie reply (server busy): both are its answer.
                val type = buffer[0].toInt()
                val receiver = ByteBuffer.wrap(buffer, 8, 4).order(ByteOrder.LITTLE_ENDIAN).int
                val forUs = (type == 2 && reply.length == 92 && receiver == sender) ||
                    (type == 3 && reply.length == 64 && ByteBuffer.wrap(buffer, 4, 4).order(ByteOrder.LITTLE_ENDIAN).int == sender)
                if (forUs) return@withContext ((System.nanoTime() - start) / 1_000_000).coerceAtLeast(1)
            }
        }
    }
    -1L
}

/**
 * IKEv2: an IKE_SA_INIT request on UDP 500, the first message every IKEv2
 * client sends. Any answer from the IKE daemon (the normal response or an
 * INVALID_KE_PAYLOAD notify) carries our SPI and is its real round trip. The
 * half-open exchange is dropped by the server on its own after a few seconds.
 */
internal actual suspend fun ikeSaInitMillis(host: String, port: Int, timeoutMs: Int): Long =
    withContext(Dispatchers.IO) {
        val target = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return@withContext -1L
        val random = SecureRandom()
        DatagramSocket().use { socket ->
            socket.soTimeout = timeoutMs.coerceIn(300, 10_000)
            val buffer = ByteArray(4096)
            repeat(2) {
                val spi = ByteArray(8).also { random.nextBytes(it) }
                val packet = ikeSaInit(spi, random)
                val start = System.nanoTime()
                runCatching { socket.send(DatagramPacket(packet, packet.size, InetSocketAddress(target, port))) }
                    .onFailure { return@withContext -1L }
                val deadline = start + socket.soTimeout * 1_000_000L
                while (System.nanoTime() < deadline) {
                    val reply = DatagramPacket(buffer, buffer.size)
                    val got = runCatching { socket.receive(reply); true }.getOrDefault(false)
                    if (!got) break
                    if (reply.length >= 28 && buffer.copyOfRange(0, 8).contentEquals(spi) && buffer[18].toInt() == 34) {
                        return@withContext ((System.nanoTime() - start) / 1_000_000).coerceAtLeast(1)
                    }
                }
            }
        }
        -1L
    }

/** IKE_SA_INIT: SA (AES-CBC-256, HMAC-SHA2-256 PRF, SHA2-256-128, MODP-2048), KE, Nonce. */
private fun ikeSaInit(spi: ByteArray, random: SecureRandom): ByteArray {
    fun transform(last: Boolean, type: Int, id: Int, attr: ByteArray = ByteArray(0)): ByteArray =
        ByteBuffer.allocate(8 + attr.size)
            .put((if (last) 0 else 3).toByte()).put(0)
            .putShort((8 + attr.size).toShort())
            .put(type.toByte()).put(0).putShort(id.toShort())
            .put(attr).array()
    val keyLen = ByteBuffer.allocate(4).putShort(0x800e.toShort()).putShort(256).array()
    val transforms = transform(false, 1, 12, keyLen) + transform(false, 2, 5) +
        transform(false, 3, 12) + transform(true, 4, 14)
    val proposal = ByteBuffer.allocate(8 + transforms.size)
        .put(0).put(0).putShort((8 + transforms.size).toShort())
        .put(1).put(1).put(0).put(4).put(transforms).array()
    val sa = ByteBuffer.allocate(4 + proposal.size)
        .put(34).put(0).putShort((4 + proposal.size).toShort()).put(proposal).array()
    val keData = ByteArray(256).also { random.nextBytes(it) }
    val ke = ByteBuffer.allocate(8 + keData.size)
        .put(40).put(0).putShort((8 + keData.size).toShort())
        .putShort(14).putShort(0).put(keData).array()
    val nonceData = ByteArray(32).also { random.nextBytes(it) }
    val nonce = ByteBuffer.allocate(4 + nonceData.size)
        .put(0).put(0).putShort((4 + nonceData.size).toShort()).put(nonceData).array()
    val body = sa + ke + nonce
    val header = ByteBuffer.allocate(28)
        .put(spi).put(ByteArray(8))
        .put(33).put(0x20).put(34).put(0x08)
        .putInt(0).putInt(28 + body.size).array()
    return header + body
}
