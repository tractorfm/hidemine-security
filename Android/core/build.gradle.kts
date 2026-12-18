plugins {
    `java-library`
    id("org.jetbrains.kotlin.jvm")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    // X25519, HKDF; Argon2 for the JVM tests (the app uses the native build in :argon2).
    api("org.bouncycastle:bcprov-jdk18on:1.87")
    // The vault index is a binary property list, as Swift's PropertyListEncoder writes it.
    api("com.googlecode.plist:dd-plist:1.31")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlin:kotlin-test-junit:2.4.20")
}

tasks.test {
    // Argon2 at 128 MiB in several tests at once.
    maxHeapSize = "3g"
    // The fixtures shared with the Swift tests (docs/android.md section 4). IOSFixtureTests and
    // AndroidFixtureTests read and check both sets on every run; with HM_WRITE_FIXTURES=1,
    // AndroidFixtureTests first writes Core/Tests/Fixtures/android anew.
    val fixtures = rootProject.file("../Core/Tests/Fixtures")
    val writeFixtures = providers.environmentVariable("HM_WRITE_FIXTURES").getOrElse("")
    systemProperty("hidemine.fixtures", fixtures.absolutePath)
    systemProperty("hidemine.writeFixtures", writeFixtures)
    systemProperty("java.awt.headless", "true")
    inputs.dir(fixtures).withPathSensitivity(PathSensitivity.RELATIVE).withPropertyName("fixtures")
    if (writeFixtures.isNotEmpty() && writeFixtures != "0") {
        outputs.upToDateWhen { false }
        outputs.cacheIf { false }
    }
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
