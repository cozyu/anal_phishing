import json
import os
import uuid
from datetime import datetime
from pathlib import Path

HISTORY_DIR = Path(__file__).parent / "history"


def _ensure_dir(subdir: str) -> Path:
    path = HISTORY_DIR / subdir
    path.mkdir(parents=True, exist_ok=True)
    return path


def save(category: str, title: str, data: dict) -> str:
    """결과를 JSON 파일로 저장. ID를 반환."""
    dir_path = _ensure_dir(category)
    record_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    record = {
        "id": record_id,
        "category": category,
        "title": title,
        "created_at": datetime.now().isoformat(),
        "data": data,
    }
    filepath = dir_path / f"{record_id}.json"
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(record, f, ensure_ascii=False, indent=2)
    return record_id


def list_records(category: str) -> list:
    """카테고리별 저장된 결과 목록 (최신순)."""
    dir_path = HISTORY_DIR / category
    if not dir_path.exists():
        return []
    records = []
    for filepath in dir_path.glob("*.json"):
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                record = json.load(f)
            records.append({
                "id": record["id"],
                "title": record["title"],
                "created_at": record["created_at"],
            })
        except Exception:
            continue
    records.sort(key=lambda r: r["created_at"], reverse=True)
    return records


def get_record(category: str, record_id: str) -> dict | None:
    """ID로 저장된 결과 조회."""
    filepath = HISTORY_DIR / category / f"{record_id}.json"
    if not filepath.exists():
        return None
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def delete_record(category: str, record_id: str) -> bool:
    """저장된 결과 삭제."""
    filepath = HISTORY_DIR / category / f"{record_id}.json"
    if filepath.exists():
        filepath.unlink()
        return True
    return False
