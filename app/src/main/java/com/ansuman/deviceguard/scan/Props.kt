package com.ansuman.deviceguard.scan

/** Reads every system property with ONE `getprop` call instead of one process per key. */
object Props {
    private val LINE = Regex("""^\[(.+?)]: \[(.*)]$""")

    fun parse(lines: Sequence<String>): Map<String, String> =
        lines.mapNotNull { line -> LINE.find(line.trim())?.destructured?.let { (k, v) -> k to v } }.toMap()

    fun dump(): Map<String, String> = try {
        val p = ProcessBuilder("getprop").redirectErrorStream(true).start()
        val map = p.inputStream.bufferedReader().useLines { parse(it) }
        p.waitFor()
        map
    } catch (e: Exception) {
        emptyMap()
    }
}
