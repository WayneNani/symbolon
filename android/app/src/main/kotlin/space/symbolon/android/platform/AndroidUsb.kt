package space.symbolon.android.platform

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.os.Build
import space.symbolon.android.core.UsbInterfaceInfo
import space.symbolon.android.core.UsbPort
import space.symbolon.android.core.UsbSystem

/** The USB host port of the phone. A device is only used after the user allowed it in the system's own question. */
class AndroidUsb(private val context: Context) : UsbSystem {
    /** Null on a phone without a USB host port. */
    private val manager: UsbManager? = context.getSystemService(UsbManager::class.java)

    private fun device(name: String): UsbDevice? = manager?.deviceList?.get(name)

    override fun interfaces(): List<UsbInterfaceInfo> =
        manager?.deviceList.orEmpty().values.flatMap { d -> (0 until d.interfaceCount).map { info(d, it) } }

    private fun info(d: UsbDevice, index: Int): UsbInterfaceInfo {
        val i = d.getInterface(index)
        return UsbInterfaceInfo(d.deviceName, index, i.interfaceClass, i.interfaceSubclass, i.interfaceProtocol,
            i.alternateSetting, endpoint(i, UsbConstants.USB_DIR_IN)?.maxPacketSize ?: 0,
            endpoint(i, UsbConstants.USB_DIR_OUT)?.maxPacketSize ?: 0)
    }

    private fun endpoint(i: UsbInterface, direction: Int): UsbEndpoint? = (0 until i.endpointCount).map { i.getEndpoint(it) }
        .firstOrNull { it.type == UsbConstants.USB_ENDPOINT_XFER_INT && it.direction == direction }

    override fun allowed(device: String): Boolean = device(device)?.let { manager?.hasPermission(it) } == true

    /**
     * The broadcast only says that the question is closed; the answer is [allowed]. So the intent can be immutable, and a
     * broadcast that another app fakes grants nothing.
     */
    override fun ask(device: String, closed: () -> Unit) {
        val d = device(device) ?: return closed()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                context.unregisterReceiver(this)
                closed()
            }
        }
        register(receiver)
        val intent = Intent(ACTION_CLOSED).setPackage(context.packageName)
        manager?.requestPermission(d, PendingIntent.getBroadcast(context, 0, intent, PendingIntent.FLAG_IMMUTABLE))
    }

    @SuppressLint("UnspecifiedRegisterReceiverFlag") // the flag exists since Android 13
    private fun register(receiver: BroadcastReceiver) {
        val filter = IntentFilter(ACTION_CLOSED)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            context.registerReceiver(receiver, filter)
        }
    }

    override fun open(i: UsbInterfaceInfo): UsbPort? {
        val d = device(i.device) ?: return null
        if (info(d, i.index) != i) return null // another device by now
        val c = manager?.openDevice(d) ?: return null
        val claimed = d.getInterface(i.index)
        if (!c.claimInterface(claimed, true)) {
            c.close()
            return null
        }
        return Port(c, claimed)
    }

    private inner class Port(private val c: UsbDeviceConnection, private val i: UsbInterface) : UsbPort {
        private val reportsIn = endpoint(i, UsbConstants.USB_DIR_IN)
        private val reportsOut = endpoint(i, UsbConstants.USB_DIR_OUT)

        override fun descriptor(into: ByteArray): Int = c.controlTransfer(UsbConstants.USB_DIR_IN or TO_INTERFACE,
            GET_DESCRIPTOR, REPORT_DESCRIPTOR shl 8, i.id, into, into.size, TIMEOUT)

        // For an interrupt endpoint the kernel makes these interrupt transfers.
        override fun write(report: ByteArray): Int = c.bulkTransfer(reportsOut, report, report.size, TIMEOUT)

        override fun read(into: ByteArray, timeoutMillis: Int): Int = c.bulkTransfer(reportsIn, into, into.size, timeoutMillis)

        override fun close() {
            c.releaseInterface(i)
            c.close()
        }
    }

    private companion object {
        const val ACTION_CLOSED = "space.symbolon.android.action.USB_QUESTION_CLOSED"

        // USB 2.0 §9.3 and HID 1.11 §7.1.1.
        const val TO_INTERFACE = 1
        const val GET_DESCRIPTOR = 6
        const val REPORT_DESCRIPTOR = 0x22
        const val TIMEOUT = 1_000
    }
}
