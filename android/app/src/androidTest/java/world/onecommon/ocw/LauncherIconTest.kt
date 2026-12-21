package world.onecommon.ocw

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.drawable.AdaptiveIconDrawable
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import androidx.test.ext.junit.runners.AndroidJUnit4

@RunWith(AndroidJUnit4::class)
class LauncherIconTest {
    @Test
    fun launcherForegroundContainsTheApprovedOcwArtworkWithinSafeArea() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val icon = context.packageManager.getApplicationIcon(context.packageName)
        assertTrue("Application icon must be adaptive", icon is AdaptiveIconDrawable)

        val adaptive = icon as AdaptiveIconDrawable
        val foreground = adaptive.foreground
        assertNotNull("Launcher foreground must be present", foreground)

        val bitmap = Bitmap.createBitmap(256, 256, Bitmap.Config.ARGB_8888)
        foreground!!.setBounds(0, 0, 256, 256)
        foreground.draw(Canvas(bitmap))

        // The whole foreground image must be inset into the adaptive-icon safe zone.
        var minX = bitmap.width
        var minY = bitmap.height
        var maxX = -1
        var maxY = -1
        var greenArtworkPixels = 0
        for (y in 0 until bitmap.height) {
            for (x in 0 until bitmap.width) {
                val pixel = bitmap.getPixel(x, y)
                if (Color.alpha(pixel) > 0) {
                    minX = minOf(minX, x)
                    minY = minOf(minY, y)
                    maxX = maxOf(maxX, x)
                    maxY = maxOf(maxY, y)
                }
                if (Color.green(pixel) > 155 &&
                    Color.red(pixel) > 100 &&
                    Color.blue(pixel) > 100
                ) greenArtworkPixels++
            }
        }
        assertTrue("Foreground must be inset from the left edge", minX >= 32)
        assertTrue("Foreground must be inset from the top edge", minY >= 32)
        assertTrue("Foreground must be inset from the right edge", maxX <= 223)
        assertTrue("Foreground must be inset from the bottom edge", maxY <= 223)
        assertTrue(
            "The supplied OCW green AI figure must remain visible",
            greenArtworkPixels > 250
        )
    }

    @Test
    fun legacyLauncherIconResourceIsPresent() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val iconId = context.resources.getIdentifier("ic_launcher", "mipmap", context.packageName)
        assertTrue("A legacy mipmap launcher icon must be packaged", iconId != 0)
    }
}
