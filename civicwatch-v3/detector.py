"""Optional YOLOv8 detector. Put your trained weights at models/pothole.pt"""
import io
from pathlib import Path
from PIL import Image
W = Path(__file__).parent / "models" / "pothole.pt"
_m = None
def detect(raw):
    global _m
    if not W.exists(): return None
    try: from ultralytics import YOLO
    except ImportError: return None
    if _m is None: _m = YOLO(str(W))
    r = _m(Image.open(io.BytesIO(raw)).convert("RGB"), verbose=False)[0]
    if not len(r.boxes):
        return {"is_hazard": False, "category": "Other", "severity": 1, "description": "No pothole detected."}
    area = max(float((b.xyxyn[0][2]-b.xyxyn[0][0])*(b.xyxyn[0][3]-b.xyxyn[0][1])) for b in r.boxes)
    return {"is_hazard": True, "category": "Pothole", "severity": min(5, 1+int(area*25)),
            "description": f"{len(r.boxes)} pothole(s) detected; largest covers {area*100:.0f}% of the frame.", "confident": True}
