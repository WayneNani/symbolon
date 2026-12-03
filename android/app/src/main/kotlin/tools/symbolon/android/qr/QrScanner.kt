package tools.symbolon.android.qr

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Surface
import java.util.concurrent.Executor

/**
 * The camera part of the pairing scanner (spec/05 PR-9) with the platform's Camera2 API (no camera library): the
 * back camera streams into a preview texture and an [ImageReader]; the Y plane of each latest frame goes to
 * [QrCodes.decode] on the scanner's own thread. The first pairing payload ends the scan and is handed to [found]
 * (on that thread). Frames are never stored. The app holds FLAG_SECURE, so the preview is not in screenshots.
 *
 * Not covered by the unit tests (no camera on the JVM); the decoder is (QrCodesTest).
 */
class QrScanner(private val context: Context, private val found: (String) -> Unit, private val failed: () -> Unit) {
    private val thread = HandlerThread("symbolon-qr").apply { start() }
    private val handler = Handler(thread.looper)

    // Camera callbacks run on the camera's own threads (a direct executor), so that a camera that opens after stop
    // is still closed; the fields below are guarded by lock.
    private val direct = Executor { it.run() }
    private val lock = Any()
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private var previewSurface: Surface? = null

    @Volatile
    private var done = false

    /** Opens the back camera into [preview]; [failed] when there is none or the permission is missing. */
    @SuppressLint("MissingPermission") // checked right here
    fun start(preview: SurfaceTexture) {
        if (context.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            failed()
            return
        }
        val manager = context.getSystemService(CameraManager::class.java)
        val id = manager.cameraIdList.firstOrNull {
            manager.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) ==
                CameraCharacteristics.LENS_FACING_BACK
        } ?: manager.cameraIdList.firstOrNull()
        if (id == null) {
            failed()
            return
        }
        val size = frameSize(manager.getCameraCharacteristics(id))
        if (size == null) {
            failed()
            return
        }
        preview.setDefaultBufferSize(size.width, size.height)
        val surface = Surface(preview)
        previewSurface = surface
        val r = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2)
        reader = r
        r.setOnImageAvailableListener({ onFrame(it) }, handler)
        try {
            manager.openCamera(id, direct, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    synchronized(lock) {
                        if (done) {
                            camera.close()
                            return
                        }
                        device = camera
                    }
                    open(camera, surface, r)
                }

                override fun onDisconnected(camera: CameraDevice) = camera.close()

                override fun onError(camera: CameraDevice, error: Int) {
                    camera.close()
                    failed()
                }
            })
        } catch (_: Exception) {
            failed()
        }
    }

    private fun open(camera: CameraDevice, preview: Surface, r: ImageReader) {
        val outputs = listOf(OutputConfiguration(preview), OutputConfiguration(r.surface))
        val config = SessionConfiguration(SessionConfiguration.SESSION_REGULAR, outputs, direct,
            object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(s: CameraCaptureSession) {
                    synchronized(lock) {
                        if (done) {
                            s.close()
                            return
                        }
                        session = s
                    }
                    val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                        addTarget(preview)
                        addTarget(r.surface)
                        set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                    }.build()
                    try {
                        s.setRepeatingRequest(request, null, handler)
                    } catch (_: Exception) {
                        failed()
                    }
                }

                override fun onConfigureFailed(s: CameraCaptureSession) = failed()
            })
        try {
            camera.createCaptureSession(config)
        } catch (_: Exception) {
            failed() // closed meanwhile, or the camera refused the outputs
        }
    }

    /** Reads the Y plane of the latest frame and decodes it. */
    private fun onFrame(r: ImageReader) {
        val image = r.acquireLatestImage() ?: return
        val text = image.use {
            if (done) return
            val plane = it.planes[0]
            val stride = plane.rowStride
            val buffer = plane.buffer
            // The last row may end before the stride; the rest stays zero.
            val luma = ByteArray(stride * it.height)
            buffer.get(luma, 0, minOf(buffer.remaining(), luma.size))
            QrCodes.decode(luma, it.width, it.height, stride)
        }
        val payload = QrCodes.pairingCandidate(text) ?: return
        done = true
        stop()
        found(payload)
    }

    /** Closes the camera and ends the thread; idempotent. */
    fun stop() {
        val (s, d) = synchronized(lock) {
            done = true
            val open = session to device
            session = null
            device = null
            open
        }
        s?.close()
        d?.close()
        handler.post {
            reader?.close()
            previewSurface?.release()
            reader = null
            previewSurface = null
            thread.quitSafely()
        }
    }

    private companion object {
        /** A YUV size of about 1280 × 720: enough for a version-3 code at arm's length, small enough to decode fast. */
        fun frameSize(c: CameraCharacteristics): Size? {
            val map = c.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP) ?: return null
            val sizes = map.getOutputSizes(ImageFormat.YUV_420_888) ?: return null
            return sizes.filter { it.width * it.height <= 1920 * 1080 }
                .minByOrNull { kotlin.math.abs(it.width * it.height - 1280 * 720) }
        }
    }
}
