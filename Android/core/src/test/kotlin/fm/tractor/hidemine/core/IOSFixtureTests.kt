package fm.tractor.hidemine.core

import org.junit.Test
import kotlin.test.assertEquals

/**
 * docs/android.md section 4, step 2: this core opens every fixture the iOS core wrote
 * (`Core/Tests/Fixtures/ios/`, by Core/Tests/HideMineCoreTests/FixtureTests.swift) and checks
 * every value its `fixtures.json` records. The tests are those of [FixtureSuite]; they read the
 * committed files and never write them.
 */
internal class IOSFixtureTests : FixtureSuite("ios") {
    override fun regenerateHint() = "Write them with: cd Core && HM_WRITE_FIXTURES=1 swift test --filter FixtureTests"

    /**
     * Both fixture sets are written from the same inputs, so that each app checks the other on
     * the same cases. The longest pattern is found by a search that runs on each app's own
     * pattern rules: finding the same one says they agree on every dot it tried.
     */
    @Test
    fun sameInputsAsSwift() {
        val fixtures = fixtures()
        val longest = FixtureInputs.longest()
        assertEquals(
            FixtureInputs.keyPatterns(longest),
            fixtures.obj("keyDerivation").objects("cases").map { it.ints("pattern") },
        )
        assertEquals(FixtureInputs.strengthPatterns(longest), fixtures.objects("strength").map { it.ints("pattern") })
        assertEquals(FixtureInputs.markdown, fixtures.objects("markdown").map { it.string("input") })
        assertEquals(FixtureInputs.blobSizes.map { "blobs/$it" }, fixtures.objects("blobs").map { it.string("path") })
        for (blob in fixtures.objects("blobs")) {
            assertEquals(FixtureInputs.blobKey(blob.int("plainSize")).toHex(), blob.string("key"))
        }
        assertEquals(FixtureInputs.installSecret.toHex(), fixtures.obj("keyDerivation").string("installSecret"))
        assertEquals(FixtureInputs.installSecret.toHex(), fixtures.obj("store").string("installSecret"))
        assertEquals(FixtureInputs.storePattern, fixtures.obj("store").ints("pattern"))
        assertEquals(FixtureInputs.invitationKey.toHex(), fixtures.obj("transfer").string("invitationPrivateKey"))
        assertEquals(FixtureInputs.inboxKey.toHex(), fixtures.obj("sealedInbox").string("recipientPrivateKey"))
    }
}
