package com.ansuman.deviceguard

import com.ansuman.deviceguard.scan.Props
import org.junit.Assert.assertEquals
import org.junit.Test

class PropsTest {
    @Test fun parsesGetpropOutput() {
        val m = Props.parse(sequenceOf(
            "[ro.boot.verifiedbootstate]: [green]",
            "[ro.build.tags]: [release-keys]",
            "[empty.value]: []",
            "garbage line",
        ))
        assertEquals("green", m["ro.boot.verifiedbootstate"])
        assertEquals("release-keys", m["ro.build.tags"])
        assertEquals("", m["empty.value"])
        assertEquals(3, m.size)
    }
}
