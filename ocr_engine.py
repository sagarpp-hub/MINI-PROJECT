"""OCR engine with OpenCV preprocessing, rotation handling, Tesseract + ONNX fallback, and Vision LLM support."""

from __future__ import annotations

import base64
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import cv2
import numpy as np
from PIL import Image

import config


@dataclass
class OCRResult:
    """Structured output from OCR processing."""

    success: bool
    text: str
    engine: str
    rotated_angle: int = 0
    confidence: float = 0.0
    visual_notes: list[str] = field(default_factory=list)
    has_table: bool = False
    has_chart: bool = False
    error: str = ""


_RAPID_OCR_INSTANCE: Any = None


def _find_tesseract_binary() -> str | None:
    """Locate Tesseract OCR binary if installed on Windows/Linux/macOS."""
    if config.TESSERACT_CMD and Path(config.TESSERACT_CMD).exists():
        return config.TESSERACT_CMD
    found = shutil.which("tesseract")
    if found:
        return found
    for candidate in (
        Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe"),
        Path(r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"),
    ):
        if candidate.exists():
            return str(candidate)
    return None


def _get_rapid_ocr() -> Any:
    """Lazily initialize RapidOCR ONNX engine."""
    global _RAPID_OCR_INSTANCE
    if _RAPID_OCR_INSTANCE is None:
        from rapidocr_onnxruntime import RapidOCR

        _RAPID_OCR_INSTANCE = RapidOCR()
    return _RAPID_OCR_INSTANCE


def _load_image_bgr(image_source: Path | str | bytes | np.ndarray) -> np.ndarray:
    """Load an image from file path, raw bytes, or numpy array into BGR format."""
    if isinstance(image_source, np.ndarray):
        return image_source
    if isinstance(image_source, (bytes, bytearray)):
        arr = np.frombuffer(bytes(image_source), dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            raise ValueError("Unable to decode image bytes.")
        return img
    path = Path(image_source)
    if not path.exists():
        raise FileNotFoundError(f"Image file not found: {path}")
    # Use np.fromfile + cv2.imdecode to handle Windows Unicode paths cleanly
    arr = np.fromfile(str(path), dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        with Image.open(path) as pil_img:
            rgb = np.array(pil_img.convert("RGB"))
            img = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    return img


def preprocess_image_for_ocr(image_bgr: np.ndarray) -> np.ndarray:
    """Enhance image quality before OCR: upscale small scans, grayscale, CLAHE, denoise, and deskew."""
    h, w = image_bgr.shape[:2]
    if min(h, w) < 900:
        scale = min(2.5, 1100.0 / max(1, min(h, w)))
        image_bgr = cv2.resize(image_bgr, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)

    gray = cv2.cvtColor(image_bgr, cv2.COLOR_BGR2GRAY) if len(image_bgr.shape) == 3 else image_bgr.copy()
    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    enhanced = clahe.apply(gray)
    denoised = cv2.medianBlur(enhanced, 3)

    # Mild deskew for tilted scans (-15 to +15 deg)
    _, thresh = cv2.threshold(denoised, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    coords = np.column_stack(np.where(thresh > 0))
    if len(coords) > 100:
        angle = cv2.minAreaRect(coords)[-1]
        if angle < -45:
            angle = -(90 + angle)
        else:
            angle = -angle
        if 0.8 <= abs(angle) <= 15.0:
            center = (denoised.shape[1] // 2, denoised.shape[0] // 2)
            rot_mat = cv2.getRotationMatrix2D(center, angle, 1.0)
            denoised = cv2.warpAffine(
                denoised, rot_mat, (denoised.shape[1], denoised.shape[0]),
                flags=cv2.INTER_CUBIC, borderMode=cv2.BORDER_REPLICATE,
            )

    return denoised


def detect_visual_structures(image_bgr: np.ndarray) -> dict[str, Any]:
    """Detect table grids and chart/graph visual indicators using OpenCV."""
    gray = cv2.cvtColor(image_bgr, cv2.COLOR_BGR2GRAY) if len(image_bgr.shape) == 3 else image_bgr
    _, inv = cv2.threshold(gray, 200, 255, cv2.THRESH_BINARY_INV)

    h_kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (max(20, gray.shape[1] // 18), 1))
    v_kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (1, max(20, gray.shape[0] // 18)))
    h_lines = cv2.morphologyEx(inv, cv2.MORPH_OPEN, h_kernel, iterations=1)
    v_lines = cv2.morphologyEx(inv, cv2.MORPH_OPEN, v_kernel, iterations=1)

    h_count = int(cv2.connectedComponents(h_lines)[0] - 1)
    v_count = int(cv2.connectedComponents(v_lines)[0] - 1)
    has_table = h_count >= 2 and v_count >= 2

    # Heuristic chart signal: colored filled rectangular/line elements alongside axes
    has_chart = False
    colored_bars = 0
    if len(image_bgr.shape) == 3:
        hsv = cv2.cvtColor(image_bgr, cv2.COLOR_BGR2HSV)
        sat_mask = (hsv[:, :, 1] > 60) & (hsv[:, :, 2] > 50)
        sat_ratio = float(np.mean(sat_mask))
        num_labels, _, stats, _ = cv2.connectedComponentsWithStats(sat_mask.astype(np.uint8))
        for i in range(1, num_labels):
            area = int(stats[i, cv2.CC_STAT_AREA])
            if 150 <= area <= gray.shape[0] * gray.shape[1] * 0.4:
                colored_bars += 1
        has_chart = (sat_ratio > 0.015 and colored_bars >= 2) or (h_count >= 1 and v_count >= 1 and colored_bars >= 2)

    notes: list[str] = []
    if has_table:
        notes.append(f"Grid table structure detected ({h_count} horizontal, {v_count} vertical lines)")
    if has_chart:
        notes.append(f"Chart/graph visual elements detected ({colored_bars} colored plot regions)")

    return {
        "has_table": has_table,
        "has_chart": has_chart,
        "h_lines": h_count,
        "v_lines": v_count,
        "colored_regions": colored_bars,
        "notes": notes,
    }


def _ocr_with_tesseract(image_gray: np.ndarray, tesseract_bin: str) -> tuple[str, float, int]:
    """Run Tesseract OCR with OSD rotation correction if available."""
    import pytesseract

    pytesseract.pytesseract.tesseract_cmd = tesseract_bin
    rotated = 0
    try:
        osd = pytesseract.image_to_osd(image_gray, output_type=pytesseract.Output.DICT)
        rot = int(osd.get("rotate", 0))
        if rot in (90, 180, 270):
            rotated = rot
            if rot == 90:
                image_gray = cv2.rotate(image_gray, cv2.ROTATE_90_CLOCKWISE)
            elif rot == 180:
                image_gray = cv2.rotate(image_gray, cv2.ROTATE_180)
            elif rot == 270:
                image_gray = cv2.rotate(image_gray, cv2.ROTATE_90_COUNTERCLOCKWISE)
    except Exception:
        pass

    text = pytesseract.image_to_string(image_gray, config="--psm 6") or ""
    return text.strip(), 0.85 if text.strip() else 0.0, rotated


def _ocr_with_rapidocr(image_gray: np.ndarray) -> tuple[str, float, int]:
    """Run RapidOCR ONNX engine, checking 90/180/270 rotations if 0 deg yields sparse text."""
    engine = _get_rapid_ocr()

    def _run_one(img: np.ndarray) -> tuple[str, float]:
        rgb = cv2.cvtColor(img, cv2.COLOR_GRAY2RGB) if len(img.shape) == 2 else img
        res, _elapse = engine(rgb)
        if not res:
            return "", 0.0
        lines = [item[1] for item in res if len(item) >= 2 and item[1]]
        confs = [float(item[2]) for item in res if len(item) >= 3]
        avg_conf = sum(confs) / len(confs) if confs else 0.75
        return "\n".join(lines).strip(), round(avg_conf, 3)

    best_text, best_conf = _run_one(image_gray)
    best_rot = 0

    if len(best_text) < 12 or best_conf < 0.55:
        for angle, rot_code in (
            (90, cv2.ROTATE_90_CLOCKWISE),
            (180, cv2.ROTATE_180),
            (270, cv2.ROTATE_90_COUNTERCLOCKWISE),
        ):
            cand_img = cv2.rotate(image_gray, rot_code)
            t, c = _run_one(cand_img)
            if len(t) > len(best_text) * 1.25 and c >= best_conf:
                best_text, best_conf, best_rot = t, c, angle

    return best_text, best_conf, best_rot


def analyze_image_with_vision_llm(
    image_bytes: bytes,
    prompt: str = "Describe this image, extract any table values, and explain any chart trends accurately.",
    mime_type: str = "image/png",
) -> str | None:
    """Optionally call a configured Vision-capable LLM (OpenAI or Gemini) on an authorized image."""
    provider = config.LLM_PROVIDER
    if provider == "local":
        return None

    b64 = base64.b64encode(image_bytes).decode("ascii")
    if provider == "openai" and config.OPENAI_API_KEY:
        try:
            from openai import OpenAI

            kwargs: dict[str, Any] = {"api_key": config.OPENAI_API_KEY}
            if config.OPENAI_BASE_URL:
                kwargs["base_url"] = config.OPENAI_BASE_URL
            client = OpenAI(**kwargs)
            resp = client.chat.completions.create(
                model=config.VISION_MODEL or "gpt-4o-mini",
                messages=[
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": prompt},
                            {"type": "image_url", "image_url": {"url": f"data:{mime_type};base64,{b64}"}},
                        ],
                    }
                ],
                max_tokens=500,
                temperature=0.2,
            )
            return resp.choices[0].message.content
        except Exception:
            return None

    if provider == "gemini" and config.GEMINI_API_KEY:
        try:
            import requests

            model = config.LLM_MODEL or "gemini-2.5-flash"
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={config.GEMINI_API_KEY}"
            payload = {
                "contents": [
                    {
                        "parts": [
                            {"text": prompt},
                            {"inlineData": {"mimeType": mime_type, "data": b64}},
                        ]
                    }
                ],
                "generationConfig": {"temperature": 0.2, "maxOutputTokens": 500},
            }
            r = requests.post(url, json=payload, timeout=25)
            if r.status_code == 200:
                candidates = r.json().get("candidates") or []
                if candidates:
                    return candidates[0]["content"]["parts"][0]["text"]
        except Exception:
            return None

    return None


def run_ocr_on_image(
    image_source: Path | str | bytes | np.ndarray,
    use_vision_llm: bool = True,
) -> OCRResult:
    """Preprocess an image, run OCR (Tesseract if installed, else RapidOCR ONNX), and analyze visual structures."""
    try:
        img_bgr = _load_image_bgr(image_source)
    except Exception as exc:
        return OCRResult(
            success=False,
            text="",
            engine="none",
            error=f"Failed to load image for OCR: {exc}",
        )

    visual_info = detect_visual_structures(img_bgr)
    preprocessed = preprocess_image_for_ocr(img_bgr)

    text = ""
    conf = 0.0
    rot = 0
    engine_used = "none"
    errors: list[str] = []

    tesseract_bin = _find_tesseract_binary()
    if tesseract_bin:
        try:
            text, conf, rot = _ocr_with_tesseract(preprocessed, tesseract_bin)
            engine_used = "tesseract"
        except Exception as exc:
            errors.append(f"Tesseract failed: {exc}")

    if not text:
        try:
            text, conf, rot = _ocr_with_rapidocr(preprocessed)
            engine_used = "rapidocr_onnx" if not tesseract_bin else f"rapidocr_onnx (tesseract fallback)"
        except Exception as exc:
            errors.append(f"RapidOCR failed: {exc}")

    vision_summary = None
    if use_vision_llm and config.LLM_PROVIDER != "local":
        ok, buf = cv2.imencode(".png", img_bgr)
        if ok:
            vision_summary = analyze_image_with_vision_llm(bytes(buf))

    combined_parts = []
    if text:
        combined_parts.append(text)
    if vision_summary:
        combined_parts.append(f"[Vision LLM Analysis]\n{vision_summary}")
    if visual_info["notes"]:
        combined_parts.append("[Visual Structure] " + "; ".join(visual_info["notes"]))

    final_text = "\n\n".join(combined_parts).strip()
    if not final_text and errors:
        return OCRResult(
            success=False,
            text="",
            engine=engine_used,
            has_table=visual_info["has_table"],
            has_chart=visual_info["has_chart"],
            visual_notes=visual_info["notes"],
            error="; ".join(errors),
        )

    return OCRResult(
        success=True,
        text=final_text,
        engine=engine_used,
        rotated_angle=rot,
        confidence=conf,
        visual_notes=visual_info["notes"],
        has_table=visual_info["has_table"],
        has_chart=visual_info["has_chart"],
        error="; ".join(errors) if errors else "",
    )
