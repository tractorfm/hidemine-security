package fm.tractor.hidemine.core

import org.junit.Test
import kotlin.test.assertEquals

/**
 * Names are stored in the index and shown on the other platform, so they are kept the way Swift
 * keeps them. Each expectation here is what the Swift core gives for the same call (checked on
 * HideMineCore with the same inputs).
 */
internal class VaultNameRulesTests : VaultTestCase() {
    @Test
    fun namesAreTrimmedAsFoundationTrimsThem() {
        val vault = Vault.open(P(0, 1, 6), environment)
        // `.whitespacesAndNewlines` holds the zero width space and NEL ...
        assertEquals("Trip", vault.createFolder("​ Trip\u0085", parentID = null).name)
        // ... and not the information separators, which Kotlin's `trim()` takes away.
        assertEquals("\u001CTrip\u001F", vault.createFolder("\u001CTrip\u001F", parentID = null).name)
        vault.name = "​Home "
        assertEquals("Home", vault.name)
        vault.name = "\u001CHome"
        assertEquals("\u001CHome", vault.name)
    }

    @Test
    fun namesCollideAsSwiftComparesThem() {
        val vault = Vault.open(P(0, 1, 6), environment)
        // Canonically equivalent: a composed é, and e with a combining acute accent.
        vault.importData("x".utf8, name = "Café.txt", parentID = null)
        assertEquals("Café 2.txt", vault.importData("y".utf8, name = "Café.txt", parentID = null).name)
        // `lowercased()` makes every Σ a σ; `lowercase()` makes a final one ς.
        vault.createFolder("ΟΔΟΣ", parentID = null)
        assertEquals("οδοσ 2", vault.createFolder("οδοσ", parentID = null).name)
    }
}
