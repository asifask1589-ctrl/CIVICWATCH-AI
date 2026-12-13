"""Best-effort blur of faces and number plates (OpenCV Haar cascades; not guaranteed to catch all).
If OpenCV or its cascade files are missing, the image is returned unchanged instead of failing."""
import os
from PIL import Image
def blur(img):
    try:
        import cv2, numpy as np
        a = np.array(img); g = cv2.cvtColor(a, cv2.COLOR_RGB2GRAY)
        for name in ("haarcascade_frontalface_default.xml", "haarcascade_russian_plate_number.xml"):
            path = os.path.join(cv2.data.haarcascades, name)
            if not os.path.exists(path): continue
            c = cv2.CascadeClassifier(path)
            if c.empty(): continue
            for (x, y, w, h) in c.detectMultiScale(g, 1.1, 5):
                a[y:y+h, x:x+w] = cv2.GaussianBlur(a[y:y+h, x:x+w], (51, 51), 0)
        return Image.fromarray(a)
    except Exception as e:
        print("privacy blur skipped:", e); return img
