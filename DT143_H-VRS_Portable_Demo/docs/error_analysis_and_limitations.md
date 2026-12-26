# Phân tích Lỗi, Case Studies Thực tế & Giới hạn Mô hình — Đồ án DT143 (H-VRS)

> Toàn bộ số liệu và mã CVE trong tài liệu này được trích xuất trực tiếp từ `results/raw/e1_core_models.json` và `results/metrics/phase5_evaluation_summary.json` (mốc `T_assessment = 2026-12-06T20:01:32.427176+00:00`).

---

## 1. Phân tích Sâu 5 Case Studies Thực tế

### Case Study 1 — `v19_temurin_jre`: Giảm Phạt sai (*False Penalization*) khi CVSS cao nhưng EPSS thấp (`+6` bậc)
- **Thông số tổng quan:** Nhóm `language_runtimes`, `153` gói dedup (`98.69%` phủ CPE), `45` unique CVEs.
- **Kết quả:** `B0_CVSS_Sum = 4.79` (**Rank #17**) $\rightarrow$ `H_VRS_Full = 85.20` (**Rank #11**, tăng **`+6` bậc**). Phân rã cộng tính: `Exploit = 4.45`, `Patch-Age = 9.84`, `Density = 0.52`.
- **Truy vết Top-5 CVE đóng góp rủi ro:**
  1. `CVE-2026-45447` (`openssl@3.5.5-1ubuntu3.7`, CVSS `8.8`, EPSS `0.04002`, tuổi `180.11` ngày) — đóng góp `0.9763` điểm trừ (`13.44%` Exploit).
  2. `CVE-2026-34182` (`openssl@3.5.5-1ubuntu3.7`, CVSS `9.1`, EPSS `0.01057`, tuổi `180.11` ngày) — đóng góp `0.5239` điểm trừ.
  3. `CVE-2026-31789` (`openssl@3.5.5-1ubuntu3.7`, CVSS `9.8`, EPSS `0.00272`, tuổi `242.91` ngày) — đóng góp `0.5188` điểm trừ.
  4. `CVE-2026-28387` (`openssl@3.5.5-1ubuntu3.7`, CVSS `8.1`, EPSS `0.00746`, tuổi `242.91` ngày) — đóng góp `0.4995` điểm trừ.
  5. `CVE-2026-31790` (`openssl@3.5.5-1ubuntu3.7`, CVSS `7.5`, EPSS `0.00994`, tuổi `242.91` ngày) — đóng góp `0.4967` điểm trừ.
- **Nhận định:** Dù mang 45 CVE khiến `B0_CVSS_Sum` dìm xuống `4.79/100`, phần lớn các CVE trên `openssl` Ubuntu của `v19_temurin_jre` đều có EPSS rất thấp (`0.0027`–`0.0400`) và chỉ tập trung trên số ít gói (`Density = 0.52`). H-VRS đã tránh phạt oan nặng nề như Baseline CVSS thuần túy.

### Case Study 2 — `v07_mysql`: Bắt đúng Rủi ro Thực có EPSS cao & Tồn đọng lâu năm (`-5` bậc xuống `#20`)
- **Thông số tổng quan:** Nhóm `databases`, `149` gói dedup (`100.0%` phủ CPE), `39` unique CVEs.
- **Kết quả:** `B0_CVSS_Sum = 7.51` (**Rank #15**) $\rightarrow$ `H_VRS_Full = 52.16` (**Rank #20**, tụt **`-5` bậc**). Phân rã cộng tính: `Exploit = 24.88`, `Patch-Age = 20.44`, `Density = 2.51`.
- **Truy vết Top-5 CVE đóng góp rủi ro:**
  1. `CVE-2024-26256` (`libarchive@3.5.3-11.el9_8`, CVSS `7.8`, **EPSS `0.87896`**, tuổi **`971.12` ngày**) — `10.5032` điểm trừ (`34.00%` Exploit).
  2. `CVE-2023-48795` (`libssh@0.10.4-19.el9_8`, CVSS `5.9` — *Terrapin SSH*, **EPSS `0.94375`**, tuổi **`1,084.16` ngày**) — `8.5317` điểm trừ (`27.61%` Exploit).
  3. `CVE-2018-25032` (`zlib@1.2.11-40.el9`, CVSS `7.5`, **EPSS `0.51733`**, tuổi **`1,717.45` ngày**) — `6.2569` điểm trừ (`19.24%` Exploit).
  4. `CVE-2022-37434` (`zlib@1.2.11-40.el9`, CVSS `9.8`, EPSS `0.19243`, tuổi `1,584.53` ngày) — `3.5090` điểm trừ.
  5. `CVE-2023-45853` (`zlib@1.2.11-40.el9`, CVSS `9.8`, EPSS `0.03448`, tuổi `1,149.74` ngày) — `1.2191` điểm trừ.
- **Nhận định:** Trong `B0_CVSS_Sum`, `v07_mysql` (39 CVEs) còn xếp trên `v19_temurin_jre` (45 CVEs) và `v11_rabbitmq` (45 CVEs). Tuy nhiên H-VRS phát hiện `v07_mysql` chứa các lỗ hổng có xác suất khai thác thực tế rất cao (`EPSS 0.52`–`0.94`) tồn đọng từ 3–5 năm trên các gói `.el9`. *(Lưu ý thực chứng: các bản vá `.el9_8` của Red Hat/Oracle Linux thực chất có thể đã backport sửa lỗi trên phiên bản `3.5.3` / `0.10.4` / `1.2.11` — xem mục Giới hạn Backporting bên dưới).*

### Case Study 3 — `v12_nats`: Phản biện Edge-Case Nhạy quá mức ở Image Siêu nhỏ (`-3` bậc)
- **Thông số tổng quan:** Nhóm `infra_observability`, chỉ **`11` gói dedup** (`100.0%` CPE), **`1` unique CVE** (`CVE-2017-3204` trên `golang.org/x/crypto@v0.58.0`, CVSS `8.1`, EPSS `0.03156`, tuổi `3,533.21` ngày).
- **Kết quả:** `B0_CVSS_Sum = 92.22` (**Rank #6**) $\rightarrow$ `H_VRS_Full = 90.97` (**Rank #9**, tụt **`-3` bậc**). Phân rã cộng tính: `Exploit = 0.92`, `Patch-Age = 2.02`, **`Density = 6.10`** (`67.5%` tổng điểm trừ của `v12_nats`!).
- **Phân tích phản biện thẳng thắn:** Vì `v12_nats` là micro-image tối giản chỉ gồm `11` gói Go, chỉ cần `1` gói bị ảnh hưởng đã đẩy tỷ lệ mật độ $\rho_{\text{pkg}} = 1/11 = 9.09\%$, kết hợp với ngưỡng bão hòa nhạy $k_{\text{den}} = 0.25$ khiến `D_density = 0.3049` và `penalty_density = 6.10` điểm! Ngược lại, trong nghiên cứu Ablation `A2_No_PatchAge`, việc bỏ trụ `Patch-Age` đẩy `v12_nats` tụt tới `7` bậc (`#9 -> #16`) do `w3_density` tăng lên `0.3077`. **Đây là một ca biên thực tế cho thấy:** image tối giản rất an toàn về mặt tổng bề mặt tấn công, nhưng công thức $\rho_{\text{pkg}} = N_{\text{vuln}} / N_{\text{pkg}}$ không có hệ số làm mượt Laplace ($N_{\text{vuln}} / (N_{\text{pkg}} + c)$) có thể phạt hơi gắt ở nhóm micro-image `< 20` gói.

### Case Study 4 — `v18_golang_alpine`: Điểm mù Âm tính giả (*False-Negative Blind Spot*) do Thiếu CPE (`50.0%`)
- **Thông số tổng quan:** Nhóm `language_runtimes`, `38` gói dedup, nhưng chỉ có **`19/38` gói có CPE (`50.0%`)** — thấp nhất trong 20 vendors; `47` unique CVEs (chủ yếu khớp trên `go@1.22.12` và `musl@1.2.5-r8`, như `CVE-2025-61726`, `CVE-2025-68121` CVSS `10.0`, `CVE-2025-4674`, `CVE-2026-33814`, `CVE-2025-26519`).
- **Kết quả:** `B0_CVSS_Sum = 4.22` (**Rank #18**) $\rightarrow$ `H_VRS_Full = 69.13` (**Rank #19**). Phân rã: `Exploit = 4.31`, `Patch-Age = 19.69`, `Density = 6.87`.
- **Phân tích rủi ro:** Việc `19` module nội bộ của Go (`cmd/asm`, `cmd/compile`, `cmd/go`,...) không có CPE có thể không bỏ sót lỗ hổng của chính compiler `go@1.22.12` (vì `go@1.22.12` đã có CPE riêng), nhưng ở các image có tỷ lệ `binary` hoặc `go-module` tự biên dịch không gắn CPE, điểm H-VRS có nguy cơ bị **lạc quan giả (*false negative*)**. Vì vậy H-VRS luôn xuất kèm `cpe_coverage_pct` như một chỉ số tin cậy bắt buộc.

### Case Study 5 — `v14_grafana` vs. `v17_node_slim`: Tác động của $\ln(1+N_{\text{pkg}})$ & Tín hiệu EPSS Cực cao
- **`v14_grafana` (`785` gói — lớn nhất mẫu, `22` CVEs):**
  - `B0_CVSS_Sum = 21.81` (**Rank #14**) $\rightarrow$ `H_VRS_Full = 84.62` (**Rank #13**, `+1` bậc), với `Exploit = 3.61`, `Patch-Age = 9.83`, `Density = 1.94`.
  - Khi gỡ bỏ chuẩn hóa kích thước ở biến thể `A3_No_Density`, điểm của `v14_grafana` sụp từ `84.62` xuống **`37.06`** (tụt `4` bậc xuống `#17`). Ngược lại, `S(v) = ln(1 + 785) = 6.67` giúp không phạt oan image có hệ sinh thái phụ thuộc phong phú nhưng ít lỗ hổng nguy cơ cao (`CVE-2015-5237`, `CVE-2017-3204`, `CVE-2018-17075/17143/17846` đều có `EPSS ≤ 0.05`).
- **`v17_node_slim` (`282` gói, `20` CVEs, tụt `-4` bậc `#13 -> #17`):**
  - Dù số gói nhiều hơn và ít CVE hơn `v19_temurin_jre` (`20` vs `45`), `v17_node_slim` chứa **`CVE-2026-111497`** (`node@20.20.2`, CVSS **`9.8`**, EPSS **`0.99998`**, tuổi `45.24` ngày) — chỉ một lỗ hổng này chiếm tới **`91.72%`** toàn bộ trụ Exploit (`13.433` điểm trừ)! Khi bỏ EPSS ở `A1_No_EPSS`, `v17_node_slim` nhảy vọt `7` bậc từ `#17` lên `#10`, chứng minh vai trò không thể thay thế của trụ EPSS.

---

## 2. Nhận xét Trung thực về Các Điểm Chưa Hoàn Hảo từ Kết quả Thí nghiệm
1. **Khoảng cách `rank_drop` trong `E3a`/`E3b` giữa H-VRS và B0:** Trong `M2`, về **điểm số (`score_drop`)**, `H-VRS` giảm phạt oan vượt trội rõ rệt so với `B0_CVSS_Sum` (`3.85` vs `10.70` ở E3a, `p_holm = 3.71e-27`; `2.23` vs `9.61` ở E3b, `p_holm = 4.90e-32`). Tuy nhiên về **`rank_drop` trung bình**, `H-VRS` tụt `2.05` bậc trong `E3a` (so với `1.36` bậc ở `B0`, `p_holm = 1.01e-09`) và `1.36` bậc trong `E3b` (khác biệt với `B0 = 1.22` không có ý nghĩa thống kê, `p_holm = 0.435`). **Nguyên nhân kỹ thuật:** Hàm mũ `B0` bão hòa sớm dồn các vendor có lỗ hổng xuống vùng `0–25`, làm mất độ phân giải thứ hạng ở nửa dưới bảng; còn H-VRS phân bố đều điểm trong `[52, 100]` nên ngay cả một mức phạt nhỏ (`2.2–3.8` điểm) lên nhóm image sạch (`100.0`) cũng đủ tạo dịch chuyển 1–2 bậc qua nhóm `90–96`.
2. **Độ nhạy tỷ lệ `D_density` trên micro-image:** Như đã thấy ở `v12_nats` (11 gói), cần nghiên cứu bổ sung làm mượt Laplace ở giai đoạn phát triển tiếp theo.

---

## 3. Năm (05) Giới hạn Khách quan của Nghiên cứu

1. **Giới hạn *OS Distro Backporting*:** Các bản phân phối Linux (`deb`, `rpm`, `apk`) thường giữ nguyên số phiên bản gốc của phần mềm (ví dụ `zlib@1.2.11-40.el9` trên Oracle Linux 9 của `v07_mysql`, hoặc `openssl@3.5.5-1ubuntu3.7` trên Ubuntu của `v19_temurin_jre`) trong khi đã vá bảo mật qua các bản *backport*. Khớp CPE thuần túy dựa vào NVD chưa tích hợp OVAL / Security Advisories của từng distro (Debian Security Tracker, Red Hat CSAF, Ubuntu CVE Tracker) nên có thể tạo dương tính giả trên các gói OS.
2. **Độ phủ CPE không đồng đều giữa các hệ sinh thái:** Dù đạt `96.4%` toàn tập, `v18_golang_alpine` chỉ đạt `50.0%` và một số binary đóng gói tĩnh có thể thiếu CPE hoặc không khớp chuẩn `(vendor, product)` của NVD (thể hiện ở việc 5 image Debian mới nhất `nginx`, `httpd`, `haproxy`, `redis`, `memcached` có 0 CVE khớp). Tích hợp thêm đối sánh theo **PURL + OSV.dev** sẽ khắc phục triệt để hạn chế này.
3. **Proxy `CVE.published` cho Tuổi bản vá (*Patch-Age*):** Do không có mốc ngày phát hành bản vá riêng của từng nhà cung cấp trên mọi hệ sinh thái, đồ án dùng `T_assessment - CVE.published`. Đây là thước đo tuổi phơi nhiễm tái lập thống nhất, nhưng chưa phản ánh được việc một vendor đã vá nội bộ trước ngày NVD công bố hoặc chậm vá sau khi bản vá upstream ra mắt.
4. **Quy mô mẫu & Ngữ cảnh Container:** Bộ mẫu gồm `20` public container images (tập trung vào phần mềm hạ tầng mã nguồn mở); kết quả định lượng chưa thể suy diễn trực tiếp cho hệ thống doanh nghiệp đóng (*closed-source SaaS*) vốn cần thêm đánh giá vận hành/tổ chức.
5. **Thiếu nhãn Ground-Truth Sự cố Khai thác Thực tế theo Vendor:** Đồ án chưa có dữ liệu nhật ký sự cố xâm nhập thực tế gắn nhãn nhị phân cho từng vendor để đo AUC-ROC dự đoán sự cố; thay vào đó, kiểm chứng giá trị phân tách dựa trên nguồn xác suất khai thác **FIRST EPSS** và bộ thí nghiệm đối chứng có kiểm soát (`E3a/E3b/E3c`).
