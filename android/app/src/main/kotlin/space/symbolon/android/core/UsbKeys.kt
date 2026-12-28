package space.symbolon.android.core

import java.util.concurrent.CompletableFuture
import space.symbolon.mobile.SecurityKey
import space.symbolon.mobile.SecurityKeys

/*
 * Security keys on the USB port (spec/05 SK-2). Only reports pass here: the core checks the report descriptor, speaks CTAP2,
 * handles the PIN and ends a ceremony. Nothing here logs a report.
 */

/** The size of a report of a FIDO key. */
private const val REPORT = 64

/** An interface of a connected USB device, as its descriptors show it without a permission. */
data class UsbInterfaceInfo(
    val device: String,
    val index: Int,
    val usbClass: Int,
    val subclass: Int,
    val protocol: Int,
    val alternate: Int,
    /** The packet sizes of its interrupt endpoints, 0 without one. */
    val sizeIn: Int,
    val sizeOut: Int,
) {
    /** A HID interface like that of a FIDO key. Boot keyboards and mice have a subclass and a protocol: they are never opened. */
    val mayBeKey: Boolean
        get() = usbClass == HID && subclass == 0 && protocol == 0 && alternate == 0 && sizeIn == REPORT && sizeOut == REPORT

    private companion object {
        const val HID = 3
    }
}

/** The system's side of the USB port (platform/AndroidUsb). */
interface UsbSystem {
    fun interfaces(): List<UsbInterfaceInfo>
    fun allowed(device: String): Boolean

    /** Shows the system's question for [device]; [closed] runs once it is closed. */
    fun ask(device: String, closed: () -> Unit)

    /** Claims [i] for this app alone, null if that fails. */
    fun open(i: UsbInterfaceInfo): UsbPort?
}

/** A claimed interface. The transfers return the number of bytes, or -1 for a timeout as well as for a failure. */
interface UsbPort {
    fun descriptor(into: ByteArray): Int
    fun write(report: ByteArray): Int
    fun read(into: ByteArray, timeoutMillis: Int): Int
    fun close()
}

/** The keys the core may use: those the last [prepare] found. */
class UsbKeys(private val usb: UsbSystem, private val millis: () -> Long) : SecurityKeys {
    @Volatile private var keys: List<UsbInterfaceInfo> = emptyList()
    @Volatile private var question: CompletableFuture<Boolean>? = null

    /** Looks for keys and asks for those the user has not allowed yet; blocks while the system asks. */
    fun prepare(): KeyAccess {
        stopAsking()
        keys = usb.interfaces().filter { it.mayBeKey }
        if (keys.isEmpty()) return KeyAccess.MISSING
        for (device in keys.map { it.device }.distinct()) {
            if (!usb.allowed(device) && !ask(device)) break
        }
        return if (keys.any { usb.allowed(it.device) }) KeyAccess.READY else KeyAccess.DENIED
    }

    /** Waits until the question for [device] is closed; false when [stopAsking] came first. */
    private fun ask(device: String): Boolean {
        val q = CompletableFuture<Boolean>()
        question = q
        usb.ask(device) { q.complete(true) }
        return q.get()
    }

    /** Stops waiting for the user's answer. */
    fun stopAsking() {
        question?.complete(false)
    }

    override fun count(): Long = keys.size.toLong()

    override fun open(i: Long): SecurityKey {
        val key = keys[i.toInt()]
        if (!usb.allowed(key.device)) throw Exception("not allowed")
        return UsbKey(usb.open(key) ?: throw Exception("not opened"), millis)
    }
}

/** An open key. */
private class UsbKey(private val port: UsbPort, private val millis: () -> Long) : SecurityKey {
    override fun descriptor(): ByteArray {
        val b = ByteArray(MAX_DESCRIPTOR)
        val n = port.descriptor(b)
        if (n <= 0) throw Exception("no report descriptor")
        return b.copyOf(n)
    }

    override fun write(report: ByteArray) {
        if (port.write(report) != REPORT) throw Exception("report not sent")
    }

    override fun read(timeoutMillis: Long): ByteArray {
        val b = ByteArray(REPORT)
        val start = millis()
        val n = port.read(b, timeoutMillis.toInt())
        if (n == REPORT) return b
        if (n == 0) return ByteArray(0) // an empty transfer is no report; HID drivers skip it as well
        // Android reports a timeout and an unplugged key alike, but only the timeout takes its time.
        if (n < 0 && millis() - start >= timeoutMillis / 2) return ByteArray(0)
        throw Exception("no report")
    }

    override fun close() = port.close()

    private companion object {
        const val MAX_DESCRIPTOR = 4096
    }
}
