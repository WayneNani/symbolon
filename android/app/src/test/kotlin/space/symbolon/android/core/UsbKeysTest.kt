package space.symbolon.android.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The USB transport of security keys (spec/05 SK-2) against a USB port in memory. */
class UsbKeysTest {
    private val key = UsbInterfaceInfo("usb/1", 1, 3, 0, 0, 0, 64, 64)
    private var time = 0L
    private val port = Port()
    private val usb = System()
    private val keys = UsbKeys(usb) { time }

    /** A key that answers [reads] in turn; null is a timeout, a negative size a failure at once. */
    private inner class Port : UsbPort {
        val reads = ArrayDeque<Int?>()
        var written = 64
        var closed = 0
        override fun descriptor(into: ByteArray): Int = byteArrayOf(6, 7, 8).copyInto(into).let { described }
        var described = 3
        override fun write(report: ByteArray): Int = written
        override fun read(into: ByteArray, timeoutMillis: Int): Int {
            val n = reads.removeFirst()
            if (n == null) time += timeoutMillis
            if (n != null && n > 0) into.fill(9, 0, n)
            return n ?: -1
        }

        override fun close() {
            closed++
        }
    }

    private inner class System : UsbSystem {
        var found = listOf(key)
        val allowed = mutableSetOf<String>()
        val asked = mutableListOf<String>()
        var answer: (String, () -> Unit) -> Unit = { device, closed ->
            allowed += device
            closed()
        }
        var opens = true
        override fun interfaces() = found
        override fun allowed(device: String) = device in allowed
        override fun ask(device: String, closed: () -> Unit) {
            asked += device
            answer(device, closed)
        }

        override fun open(i: UsbInterfaceInfo) = port.takeIf { opens }
    }

    @Test
    fun onlyInterfacesLikeThatOfAKeyAreUsed() {
        val others = listOf(key.copy(subclass = 1, protocol = 1), key.copy(subclass = 1, protocol = 2), key.copy(subclass = 1),
            key.copy(protocol = 1), key.copy(usbClass = 11), key.copy(alternate = 1), key.copy(sizeIn = 8), key.copy(sizeOut = 0))
        usb.found = others
        assertEquals(KeyAccess.MISSING, keys.prepare())
        assertEquals(0, keys.count())
        assertTrue(usb.asked.isEmpty()) // no question for a keyboard
        usb.found = others + key
        assertEquals(KeyAccess.READY, keys.prepare())
        assertEquals(1, keys.count())
    }

    @Test
    fun asksOncePerDeviceAndUsesNoneWithoutPermission() {
        usb.answer = { _, closed -> closed() }
        assertEquals(KeyAccess.DENIED, keys.prepare())
        assertThrows(Exception::class.java) { keys.open(0) }
        usb.found = listOf(key, key.copy(index = 2), key.copy(device = "usb/2"))
        usb.asked.clear()
        usb.answer = { device, closed ->
            if (device == "usb/2") usb.allowed += device
            closed()
        }
        assertEquals(KeyAccess.READY, keys.prepare())
        assertEquals(listOf("usb/1", "usb/2"), usb.asked)
        usb.allowed += "usb/1"
        usb.asked.clear()
        assertEquals(KeyAccess.READY, keys.prepare())
        assertTrue(usb.asked.isEmpty())
    }

    /** Cancelled while the system asks: the call ends, and no other question follows. */
    @Test
    fun theQuestionCanBeLeft() {
        usb.found = listOf(key, key.copy(device = "usb/2"))
        usb.answer = { _, _ -> keys.stopAsking() }
        assertEquals(KeyAccess.DENIED, keys.prepare())
        assertEquals(listOf("usb/1"), usb.asked)
    }

    @Test
    fun aKeyThatDoesNotOpenIsAnError() {
        keys.prepare()
        usb.opens = false
        assertThrows(Exception::class.java) { keys.open(0) }
    }

    @Test
    fun passesReportsThrough() {
        keys.prepare()
        val k = keys.open(0)
        assertArrayEquals(byteArrayOf(6, 7, 8), k.descriptor())
        k.write(ByteArray(64))
        port.reads += listOf(null, 0, 64)
        assertEquals(0, k.read(200).size) // the timeout: the core asks again
        assertEquals(0, k.read(200).size) // an empty transfer as well
        assertArrayEquals(ByteArray(64) { 9 }, k.read(200))
        k.close()
        assertEquals(1, port.closed)
    }

    @Test
    fun aShortReportOrAnUnpluggedKeyIsAnError() {
        keys.prepare()
        val k = keys.open(0)
        port.reads += listOf(63, -1)
        repeat(2) { assertThrows(Exception::class.java) { k.read(200) } }
        assertTrue(port.reads.isEmpty())
        for (n in listOf(-1, 63)) {
            port.written = n
            assertThrows(Exception::class.java) { k.write(ByteArray(64)) }
        }
        port.described = -1
        assertThrows(Exception::class.java) { k.descriptor() }
        assertFalse(port.closed > 0) // the core closes it
    }
}
