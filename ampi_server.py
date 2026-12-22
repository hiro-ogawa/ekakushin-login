"""e革新から安否情報を取得してスプレッドシートに書き込み、APIで返すサーバ."""

import json
import os

import gspread
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException

from ekakushin_login import (
    _login_and_open_service,
    extract_target_user_rows,
    find_disaster_index_paged,
    open_safety_summary,
    open_target_user_list,
)

load_dotenv()

app = FastAPI()
_spreadsheet: gspread.Spreadsheet | None = None


def _get_spreadsheet() -> gspread.Spreadsheet:
    global _spreadsheet
    if _spreadsheet is None:
        gc = gspread.service_account(filename=os.environ["GOOGLE_SERVICE_ACCOUNT_JSON"])
        _spreadsheet = gc.open_by_key(os.environ["GOOGLE_SPREADSHEET_ID"])
    return _spreadsheet


def _fetch_and_write(drill_name: str) -> str:
    """全アカウントから安否情報を取得してスプレッドシートに書き込む。イベント名を返す。"""
    env = {k: os.environ[k] for k in ("E_COMPANY_ID",) if k in os.environ}
    accounts_path = os.environ.get("ACCOUNTS_FILE", "accounts.json")
    accounts = json.loads(open(accounts_path, encoding="utf-8").read())

    seen_user_ids: set[str] = set()
    all_rows: list[list[str]] = []
    header: list[str] = []
    saigai_cd = ""

    for account in accounts:
        result = _login_and_open_service(account["id"], account["password"], env)
        if result is None:
            continue
        session, lst = result

        found = find_disaster_index_paged(session, lst, drill_name)
        if found is None:
            print(f"[NG] {account['id']}: 訓練『{drill_name}』が見つかりません")
            continue
        select_index, saigai_cd, lst = found

        summary = open_safety_summary(session, lst, select_index)
        detail = open_target_user_list(session, summary)
        rows = extract_target_user_rows(detail.content)
        if not rows:
            continue

        if not header:
            header = rows[0][1:]  # No列を除く
        for row in rows[1:]:
            user_id = row[2]
            if user_id in seen_user_ids:
                continue
            seen_user_ids.add(user_id)
            all_rows.append(row[1:])  # No列を除く

    if not all_rows:
        raise HTTPException(status_code=404, detail="データが取得できませんでした")

    all_rows.sort(key=lambda r: r[1])  # ユーザーIDでソート
    event_name = f"{saigai_cd}_{drill_name}"

    sheet = _get_spreadsheet()
    try:
        ws = sheet.worksheet(event_name)
    except gspread.WorksheetNotFound:
        ws = sheet.add_worksheet(event_name, rows=1000, cols=20)

    ws.clear()
    ws.update([header] + all_rows)
    print(f"[OK] スプレッドシートに書き込みました: {event_name} ({len(all_rows)} 行)")
    return event_name


@app.get("/api/safety/list")
def get_safety_list(drill_name: str | None = None, user_id: str | None = None):
    effective_drill_name = drill_name or os.environ.get("DRILL_NAME", "")
    event_name = _fetch_and_write(effective_drill_name)
    try:
        ws = _get_spreadsheet().worksheet(event_name)
    except gspread.WorksheetNotFound:
        raise HTTPException(status_code=404, detail=f"sheet '{event_name}' not found")
    records = ws.get_all_records()
    if user_id is not None:
        return [r for r in records if str(r.get("ユーザーID")) == user_id]
    return records


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
