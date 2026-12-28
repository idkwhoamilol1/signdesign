# 城巴站牌工作室 · Citybus Sign Studio

專業級香港城巴（Citybus）與城巴機場快線（Cityflyer）巴士站牌向量製作工作室，內置**零外部依賴本地 SQLite 會員與社群系統**（採用 Node.js 22 原生 `node:sqlite`）。

> 開箱即用、零假會員、零假文章、零硬編碼密碼 — 專為直接發佈至 GitHub 與自行部署而設。

---

## 核心功能

### 1. 站牌向量設計引擎（LITE + PRO）
- **1:1 還原視覺規格**：完整保留原版城巴／機場快線貓頭鷹圖示、城巴標誌、3 欄網格、擴展 15–27 版塊，以及啟德體育園 A25S 統一機場快線路線框架。
- **桌面與手機零翻頁直改**：桌面版採用「左側開放畫布＋右側無分頁直改欄」，手機版採用「頂部固定即時畫布＋下方直改編輯」，點擊畫布任意位置即刻修改。
- **三大版本總結包**：城巴版、機場快線版、全局版自由切換（無密碼鎖）；內置 25 款即時預覽範本與 3 款車隊配色主題。
- **自動字體引擎**：背景自動下載缺失字體並快取至瀏覽器 IndexedDB，支援匯出 1:1 向量 **SVG** 與高解析 **PNG**（1x / 2x / 3x）。

### 2. 本地 SQLite 會員與三層權限系統（Guest / Member / Admin）
- **零假資料乾淨啟動**：首次啟動自動依 [`schema.sql`](schema.sql) 建立全空資料庫，完全沒有預先植入的假帳戶或假貼文。
- **隨機不可修改會員號碼**：每位註冊會員由系統以加密亂數自動配發唯一 `CTB-XXXXXXXX` 會員號碼，**不可自行輸入或修改**；登入同時支援會員號碼或電郵。
- **嚴格權限分級（RBAC）**：
  - **訪客（Guest）**：免登入略過即可使用 **LITE** 快速製牌、匯出 SVG/PNG 及唯讀瀏覽社群；無法使用 PRO、發佈、點讚、收藏、留言或管理後台。
  - **正式會員（Member）**：解鎖 **LITE＋PRO** 全部功能、發佈及編輯站牌作品與純文字貼文、點讚（Like）、收藏（Bookmark）、留言（Comment），以及管理個人頭像、密碼與安全設定。
  - **系統管理員（Admin）**：首位註冊的帳戶（或透過 `.env` `ADMIN_EMAIL`／CLI 指令指定）自動取得 `admin` 權限，擁有專屬**管理員後台**（系統統計、會員角色升降級、停用帳戶並即時撤銷所有連線、社群作品置頂、刪除違規內容、安全稽核紀錄 `audit_logs`）。

### 3. 驗證碼安全系統（註冊強制 + 登入自選 2FA）
- **註冊強制 6 位數驗證碼**：註冊前必須先獲取並驗證 6 位數一次性驗證碼（SQLite `verification_codes` 雜湊保存、10 分鐘有效、最多 5 次嘗試、防重放與冷卻限流）。
- **登入驗證碼自由開關**：會員可隨時在「會員設定」開啟或關閉「**登入時需要 6 位數驗證碼驗證（2FA）**」。
- **會員進階管理**：支援自訂頭像圖片上傳（前端自動裁切壓縮為 160×160 圓形 WebP/JPEG）、文字底色頭像、個人簡介、更改密碼（自動撤銷其他裝置連線）及一鍵登出其他裝置。

---

## 快速啟動（無需 `npm install`）

需求：**Node.js >= 22.0.0**（使用內置 `node:sqlite`，零第三方套件依賴）

```bash
# 1. 複製環境變數範本（選填）
cp .env.example .env

# 2. 啟動本地 SQLite 伺服器
npm start
# 預設運行於 http://127.0.0.1:3880，並自動建立乾淨的 ctb_studio.db
```

### 管理員（Admin）指派方式
1. **自動指派**：在全空資料庫上**第一位註冊**的會員會自動成為 `admin`。
2. **環境變數**：在 `.env` 設定 `ADMIN_EMAIL=you@example.com`。
3. **CLI 指令**：隨時將現有會員升級為管理員：
   ```bash
   npm run promote-admin -- CTB-12345678
   # 或以電郵指定
   npm run promote-admin -- member@example.com
   ```

---

## 壓力測試與安全基準（Stress Test）

內置並發壓力測試與安全驗證套件 [`tests/stress.js`](tests/stress.js)（使用獨立暫存 SQLite 資料庫，不污染正式資料）：

```bash
npm run stress
```

**實測基準結果（本機 Node.js 22 + SQLite WAL 模式）：**

| 測試項目 | 並發規模 | 耗時 / 吞吐量 | 延遲（p50 / p95） | 驗證結果 |
| --- | --- | --- | --- | --- |
| 零假資料檢查（Phase 0） | 初始啟動 | — | — | `users=0, works=0` PASS |
| 並發驗證碼註冊（Phase 1） | 40 名會員同時註冊 | 1,503 ms | 733 ms / 1,351 ms（scrypt 防暴力） | 40/40 唯一隨機 `CTB-XXXXXXXX` PASS |
| 高併發讀取壓測（Phase 3） | 50 併發 × 500 請求 | **1,118 req/s**（447 ms） | **42.3 ms / 77.6 ms**（p99 88.5 ms） | 0 錯誤 PASS |
| SQLite WAL 寫入競爭（Phase 4） | 140 筆同時發佈／讚／收藏／留言 | **1,067 writes/s**（131 ms） | **78.2 ms / 98.7 ms** | 計數器 **40/40/40 精確一致**、0 `SQLITE_BUSY` PASS |
| RBAC 與安全檢查（Phase 5） | Guest / Member / Admin + XSS / SQLi | — | — | 401/403 攔截、停用即時斷線、防降級最後管理員 PASS |
| 限流器測試（Phase 6） | 單 IP 視窗上限 25 次 | — | — | 25 次 `200` / 15 次 `429` PASS |

---

## 專案結構

```text
ctb-sign-studio/
├── index.html          # 前端工作室（LITE/PRO 站牌引擎、會員驗證、個人設定、管理員後台、作品社群）
├── server.js           # Node.js 22 零依賴 HTTP + SQLite API 伺服器
├── schema.sql          # SQLite 3 完整資料表結構（users / sessions / verification_codes / works / likes / bookmarks / comments / audit_logs）
├── tests/
│   └── stress.js       # 並發壓力測試、SQLite WAL 計數器一致性與安全 RBAC 驗證套件
├── package.json
├── .env.example
├── .gitignore
└── LICENSE
```

## License

MIT
