# Herset-Beauty
Herset-Beauty

## 廣告成效（first-party analytics）

- 管理入口：`/admin0363/ad-performance`（沿用管理員登入）。
- 首次設定：在 Supabase SQL Editor 執行 `migrations/20261130_ad_analytics.sql`；只新增四張獨立表與 engagement RPC，不更動既有訂單／購物金表。
- 伺服器使用 `SUPABASE_SERVICE_ROLE_KEY`；若未設定，可沿用既有 `SUPABASE_KEY`，但僅接受 role 為 `service_role` 的 JWT。不要將這類金鑰放在前端。匿名／authenticated 角色不可讀寫統計表。
- 廣告連結至少加上 `utm_campaign`，建議同時帶 `utm_source={{site_source_name}}&utm_medium=paid_social&utm_campaign=活動代碼&utm_content=版本代碼`。
- 記錄帶標記的進站，以及 30 分鐘訪次內的公開頁面路徑、可見時間、捲動比例。排除管理員、帳戶／登入／個資頁、DNT/GPC 與 opt-out 訪客。隱私權頁提供停用開關。
- 訂單在成功建立後以獨立對照表記錄歸因；報表讀取訂單**目前**付款狀態，不修改金額、購物金或付款結果。歸因寫入失敗不阻止結帳（獨立 client、3 秒 timeout）。
- 報表為進站 cohort，不是付款日期報表；不回補啟用前資料，不跨裝置追蹤，也不提供 Meta 曝光、花費或 7 天歸因。投放時程／花費為人工登記，與 Meta 投放設定無關。
- 1～31 天、最多 20,000 筆進站及瀏覽；超出明確標示部分資料。資料僅由報表按需讀取，瀏覽紀錄非同步上傳，不讓首頁等待統計寫入。
- 離線測試：`python -m unittest test_ad_analytics test_meta_tracking test_homepage_cache`、`node test_ad_analytics.js`、`node test_meta_purchase.js`。
- 統計收集有獨立的每程序流量限制（600 次請求／分鐘、120 次新訪次／分鐘、每訪次 20 次請求／分鐘），超過時只略過統計、不影響商品、購物車或付款。計數器只使用隨機訪次識別碼、不保存 IP，記憶體有上限。多 worker 部署應另搭配邊界層分散式限流。
