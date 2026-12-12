"""The live view must stay level with the camera, however slowly this PC draws."""

import os
import unittest
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtGui import QImage
from PyQt6.QtMultimedia import QVideoFrame, QVideoSink
from PyQt6.QtWidgets import QApplication

from ui.cctv_views import LiveViewWindow


def frame(number):
    image = QImage(64, 36, QImage.Format.Format_RGB32)
    image.fill(number)
    result = QVideoFrame(image)
    result.setStartTime(number * 40_000)
    return result


class LiveViewTests(unittest.TestCase):
    def setUp(self):
        self.app = QApplication.instance() or QApplication([])
        device = SimpleNamespace(name="Camera", model="", brand="Dahua", ip="192.0.2.1", http_port=80)
        self.window = LiveViewWindow(None, device, None, None)
        self.window._sink = QVideoSink(self.window)
        self.addCleanup(self.window.close)

    def test_frames_that_arrive_faster_than_they_are_drawn_are_skipped(self):
        for number in range(200):
            self.window._sink.setVideoFrame(frame(number))
        self.app.processEvents()
        self.window._show_latest_frame()
        self.assertEqual(self.window._frames, 1)
        self.assertEqual(self.window._last_frame, 199 * 40_000)

    def test_a_frozen_picture_is_not_counted_as_new_video(self):
        self.window._sink.setVideoFrame(frame(1))
        self.window._show_latest_frame()
        self.window._show_latest_frame()
        self.assertEqual(self.window._frames, 1)

    def test_drawing_stops_with_the_player(self):
        self.window._show_latest_frame()
        self.assertTrue(self.window._next_frame.isActive())
        self.window._stop_player()
        self.assertFalse(self.window._next_frame.isActive())
        self.window._show_latest_frame()
        self.assertFalse(self.window._next_frame.isActive())


if __name__ == "__main__":
    unittest.main()
