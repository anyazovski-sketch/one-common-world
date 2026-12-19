pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        // Bouncy Castle is mirrored to avoid a single Maven Central rate-limit bottleneck.
        maven {
            url = uri("https://maven.aliyun.com/repository/central")
            content { includeGroup("org.bouncycastle") }
        }
        maven {
            url = uri("https://repo.huaweicloud.com/repository/maven")
            content { includeGroup("org.bouncycastle") }
        }
        mavenCentral()
    }
}
rootProject.name = "OCWMobileNode"
include(":app")
