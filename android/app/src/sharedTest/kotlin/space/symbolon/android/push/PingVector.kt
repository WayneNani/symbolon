package space.symbolon.android.push

/** The "ping" vector of spec/test-vectors/webpush.json ([json]): the subscription's keys and one ping body. */
class PingVector(json: String) {
    private val block = json.split("\"name\":").drop(1).first { it.trimStart().startsWith("\"ping\"") }
    val keys = WebPush.Keys(WebPush.privateFromScalar(field("ua_private")), field("ua_public"), field("auth"))
    val body = field("body")

    private fun field(k: String) = Regex("\"$k\": \"([0-9a-f]*)\"").find(block)!!.groupValues[1]
        .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
