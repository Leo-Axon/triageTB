"""Audio quality metrics from a local recording (ffmpeg/ffprobe). Ported from tools/ffmpeg/Measure-AudioQuality.ps1.

Metrics only: RMS/peak (astats), EBU R128, silence, and a high/low band ratio (weak "muffled" proxy).
Not a MOS score and no speech-to-text. Do not claim garbled/muffled at high confidence from this alone.
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil
from pathlib import Path
from typing import Any

from ..common import case_path, error, resolve_case_file, result

DB_FLOOR = -120.0
_AST = re.compile(r"\[Parsed_astats_(\d+)\s[^\]]*\] Overall(.*?)Number of samples:\s+\d+", re.S)


def _db(m: re.Match | None) -> float | None:
    if not m:
        return None
    v = m.group(1).lower()
    if "inf" in v or "nan" in v:
        return DB_FLOOR
    return max(float(v), DB_FLOOR)


def parse_channel_log(log: str, sample_rate: int) -> dict[str, Any]:
    stats = []
    for m in _AST.finditer(log):
        blk = m.group(2)
        clip = re.search(r"Number of clipped samples:\s+(\d+)", blk)
        stats.append((int(m.group(1)), _db(re.search(r"RMS level dB:\s+(-?(?:inf|nan|[\d.]+))", blk)),
                      _db(re.search(r"Peak level dB:\s+(-?(?:inf|nan|[\d.]+))", blk)), int(clip.group(1)) if clip else 0))
    stats.sort()
    full, low, high = (stats + [None, None, None])[:3]
    rms, peak, clip = (full[1], full[2], full[3]) if full else (None, None, 0)
    lo_rms, hi_rms = (low[1] if low else None), (high[1] if high else None)
    silent = rms is not None and rms <= DB_FLOOR
    band = None
    if not silent and lo_rms is not None and hi_rms is not None and lo_rms > DB_FLOOR and hi_rms > DB_FLOOR:
        band = round(hi_rms - lo_rms, 2)
    lufs = re.findall(r"I:\s+([-\d.]+)\s+LUFS", log)
    tp = re.findall(r"True peak:\s+([-\d.]+)\s+dBTP", log)
    sil = sum(float(x) for x in re.findall(r"silence_duration:\s+([\d.]+)", log))
    hints = []
    if silent:
        hints.append("silent_channel")
    elif rms is not None and rms < -40:
        hints.append("low_level")
    if clip > 0 or (peak is not None and peak > -0.3):
        hints.append("clipping")
    if sample_rate >= 16000 and band is not None and band < -18 and (rms is None or rms > -50):
        hints.append("dull_spectrum")
    return {"rms_db": rms, "peak_db": peak, "digital_silence": silent, "clipped_samples": clip,
            "lufs_integrated": float(lufs[-1]) if lufs else None, "true_peak_db": float(tp[-1]) if tp else None,
            "silence_duration_s": round(sil, 3), "lowpass_500_rms_db": lo_rms, "highpass_2500_rms_db": hi_rms,
            "band_delta_db": band, "hints": hints}


def one_way_hint(channels: list[dict]) -> None:
    if len(channels) < 2:
        return
    alive = [c for c in channels if c["rms_db"] is not None and c["rms_db"] > -35]
    dead = [c for c in channels if c["rms_db"] is not None and c["rms_db"] < -50]
    if alive and dead:
        for c in dead:
            if "one_way_silence" not in c["hints"]:
                c["hints"].append("one_way_silence")


async def _run(*args: str) -> tuple[int, str]:
    p = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    out, _ = await asyncio.wait_for(p.communicate(), timeout=600)
    return p.returncode or 0, out.decode("utf-8", "replace")


async def measure(media_path: str, case_key: str | None = None) -> dict[str, Any]:
    ffmpeg, ffprobe = shutil.which("ffmpeg"), shutil.which("ffprobe")
    if not ffmpeg or not ffprobe:
        return result("not_checked", "ffmpeg/ffprobe not on PATH; audio metrics not measured.")
    media = resolve_case_file(media_path)
    code, out = await _run(ffprobe, "-v", "error", "-select_streams", "a:0", "-show_streams", "-of", "json", "--", str(media))
    if code != 0:
        return error("ffprobe failed on this file.")
    streams = json.loads(out).get("streams") or []
    if not streams:
        return error("No audio stream in this file.")
    ch_count, rate = int(streams[0].get("channels", 1)), int(streams[0].get("sample_rate", 8000))
    channels = []
    for i in range(ch_count):
        fc = (f"[0:a]pan=mono|c0=c{i},asplit=5[full][lo][hi][sil][eb];[full]astats=metadata=0:reset=0[fullo];"
              "[lo]lowpass=f=500,astats=metadata=0:reset=0[loo];[hi]highpass=f=2500,astats=metadata=0:reset=0[hio];"
              "[sil]silencedetect=noise=-40dB:duration=0.5[silo];[eb]ebur128[ebo]")
        code, log = await _run(ffmpeg, "-hide_banner", "-nostdin", "-vn", "-i", str(media), "-filter_complex", fc,
                               "-map", "[fullo]", "-map", "[loo]", "-map", "[hio]", "-map", "[silo]", "-map", "[ebo]",
                               "-f", "null", "-")
        if code != 0:
            return error(f"ffmpeg failed on channel {i}.")
        channels.append({"index": i, **parse_channel_log(log, rate)})
    one_way_hint(channels)
    hints = sorted({h for c in channels for h in c["hints"]})
    out_data = {"file": media.name, "channels": channels, "sample_rate": rate, "verdict": ",".join(hints) or "ok"}
    saved = None
    if case_key:
        p = case_path(case_key, "audio", Path(media.name).stem + "-audio-quality.json")
        p.write_text(json.dumps(out_data, indent=2), "utf-8")
        saved = str(p)
    return result("ok", f"verdict: {out_data['verdict']}", data=out_data, saved_path=saved, tags=["media", "recording"],
                  notes=["Metrics only, not MOS. Pair with VoIPMonitor (wire quality) before concluding a media fault."])
