# Bảng Ánh xạ Kết quả Đồ án DT143 (H-VRS) với Bài báo Nền tảng (`tyaf020`)

> **Bài báo nền tảng:** Marina Liu, Malcolm Shore, William Yeoh, Frank Jiang, Sherali Zeadally (2025). *"Toward effective cybersecurity management: a hierarchical process model with performance assessment"*, *Journal of Cybersecurity*, Vol. 11, Issue 1, `tyaf020`, DOI: `10.1093/cybsec/tyaf020`.

---

## 1. Tuyên bố Trung thực về Phạm vi So sánh (*Non-Overclaim Statement*)

> [!IMPORTANT]
> Đồ án **DT143 (H-VRS) tuyệt đối KHÔNG tuyên bố "vượt trội" trực tiếp mô hình quản trị tổ chức CSMPA của bài báo `tyaf020`**, bởi hai nghiên cứu khác nhau về **đơn vị đánh giá** và **nguồn dữ liệu**:
> - **Liu et al. (2025) (`tyaf020`)** đánh giá **chương trình quản trị an ninh mạng cấp tổ chức** (36 quy trình Strategic–Tactical–Operational) dựa trên khảo sát chuyên gia Delphi và bảng hỏi đánh giá trưởng thành/hiệu quả quy trình (CSMPA).
> - **DT143 (H-VRS)** đánh giá **rủi ro lỗ hổng kỹ thuật cấp sản phẩm/nhà cung cấp phần mềm** (nhánh *Supply Chain Management*, *Vulnerability Management* và *System Hardening*) dựa trên bằng chứng phần mềm tự động từ **SBOM + NIST NVD 2.0 + FIRST EPSS**.
>
> Mọi tuyên bố cải tiến có kiểm định thống kê trong đồ án DT143 (Wilcoxon `p_holm`, Cliff's $\delta$, 95% Bootstrap CI, Discrimination Ratio) đều được thực hiện **trực tiếp trên cùng bộ dữ liệu thật** giữa **H-VRS** với các **Baseline đơn chỉ số (`B0_CVSS_Sum`, `B1_CVSS_Mean`)** và các biến thể **Ablation (`A1`–`A3`)**.

---

## 2. Bảng Đối chiếu Toàn diện 8 Chiều giữa `tyaf020` và DT143 (H-VRS)

| # | Chiều so sánh | Liu et al. (2025) — `tyaf020` | Đồ án DT143 — H-VRS | Mối liên hệ & Kế thừa có chọn lọc |
|---|---|---|---|---|
| **1** | **Bài toán & Mục tiêu** | Khắc phục sự bất cập và phân mảnh của ISMS truyền thống bằng mô hình quản trị quy trình CSMS phân cấp kết nối mục tiêu kinh doanh (Trang 1–2). | Khắc phục hiện tượng phạt sai (*false penalization*) và thiên lệch kích thước của chấm điểm rủi ro vendor đơn chỉ số bằng mô hình đa chỉ số giải thích được. | DT143 kế thừa tinh thần chuyển dịch từ tuân thủ hình thức (*compliance-first*) sang đo lường hiệu quả thực chất. |
| **2** | **Đơn vị đánh giá** | Toàn bộ chương trình an ninh mạng của một tổ chức (*Enterprise Cybersecurity Program*, Trang 5). | Từng sản phẩm/hình ảnh phần mềm của nhà cung cấp (`20` public Docker images chia 4 nhóm chức năng). | Chuyên biệt hóa vào nhánh *Supply Chain Management* & *Vulnerability Management* của `tyaf020`. |
| **3** | **Cấu trúc phân cấp** | 3 tầng quy trình: **6 Strategic – 11 Tactical – 19 Operational** (36 quy trình); *Attributes $\rightarrow$ Controls $\rightarrow$ Processes $\rightarrow$ Overall Score* (Trang 5, 8). | 3 tầng định lượng: *CVE-level (`CVSS`, `EPSS`, `Patch-Age`)* $\rightarrow$ *3 Trụ cột (`Exploit`, `Patch-Age`, `Density`)* $\rightarrow$ *H-VRS Score [0–100]*. | **Kế thừa trực tiếp kiến trúc tổng hợp phân cấp từ dưới lên (*bottom-up aggregation*)** của CSMPA. |
| **4** | **Dữ liệu & Tự động hóa** | Modified Delphi 3 vòng (12 chuyên gia, 10 ở Vòng 3) + tự nhập liệu qua CSMPA GUI (`shorturl.at/bjFdr`, Trang 4, 7–8). Không dùng dữ liệu CVE/hệ thống thực nghiệm. | **100% tự động & thực chứng:** `3,614` gói dedup từ 20 SBOMs (`Syft v1.57.2`), `349,188` active CVEs (NVD 2.0 2015–2026), `419,895` EPSS (`v2026.06.15`). | Thay thế bảng hỏi chủ quan bằng bằng chứng phần mềm có SHA-256 checksum và chống leakage `T_assessment`. |
| **5** | **Chỉ số & Công thức** | 6 mức *Process Maturity* + 5 mức *Control Effectiveness* (trung bình có trọng số; công thức chi tiết nằm ở *Supplementary material* p. 14, Trang 8). | Công thức tường minh khóa trước tại `configs/scoring_config.json`; phân rã cộng tính chính xác (`max_err = 7.11e-15 < 1e-6`) + Top-5 CVE truy vết. | Công khai 100% công thức toán học và mã nguồn mở, đảm bảo kiểm toán từng điểm trừ. |
| **6** | **Kiểm định Định lượng & Độ ổn định** | Kiểm định đồng thuận Delphi ($\text{IQR} \le 1$, $\text{Median} \ge 4$); chưa có *case study* định lượng hay kiểm định độ nhạy trọng số (Trang 4, 8–9). | **450 lượt nhiễu E2** ($\rho \ge 0.984$, $\tau \ge 0.943$), **900 ca E3** (Wilcoxon `p_holm < 5e-27`, $\text{DR}_a = 8.27\times$, $\text{DR}_b = 14.26\times$), **Ablation E1** (`A1`–`A3`). | Bổ sung toàn bộ kiểm chứng thống kê định lượng (95% Bootstrap CI, Wilcoxon + Holm, Cliff's $\delta$). |
| **7** | **Khả năng Tái lập (*Reproducibility*)** | Công cụ ngoài `shorturl.at/bjFdr`, phụ thuộc chuyên gia phỏng vấn lại; người dùng tự gán trọng số *Importance* thủ công (Trang 7–8). | Khóa SHA-256 Docker digests, NVD `.meta`, EPSS header, `requirements.txt`, 5 seeds cố định; kiểm chứng **bit-for-bit determinism (`max_abs_diff = 0.0`)**. | Tái lập hoàn toàn chỉ bằng một lệnh CLI trong vài giây (`~5.98s` cho 20 vendors, `167.6 MB` RSS). |
| **8** | **Giới hạn Phạm vi** | Quá rộng cho doanh nghiệp nhỏ, mang tính tổng quát theo ngành, chu kỳ kiểm toán chậm 6–12 tháng (Trang 6–7, 9). | Vẫn chịu giới hạn *OS distro backporting*, độ phủ CPE không đồng đều (50% ở `v18_golang_alpine`) và dùng `CVE.published` làm proxy tuổi bản vá. | Minh bạch giới hạn kỹ thuật tại `docs/error_analysis_and_limitations.md`. |

---

## 3. Đối chiếu Khắc phục 6 Hạn chế của `tyaf020` (từ `docs/replication_sheet.md`)

| # | Hạn chế từ `tyaf020.pdf` (Phase 0) | Bằng chứng định lượng đã chứng minh trong DT143 (Phase 1–5) | Trạng thái |
|---|---|---|---|
| **1** | Đánh giá vendor chủ quan qua chứng chỉ & bảng hỏi (Trang 6, 8) | Chấm điểm tự động 20 Docker images từ `3,614` gói SBOM thật & `349,188` NVD CVEs; `0` thao tác nhập tay chủ quan. | **Đã khắc phục** |
| **2** | Thiếu kiểm chứng thực nghiệm & công thức ẩn ở *Supplementary* (Trang 8–9) | Công khai mã nguồn `src/`, `24/24` ca `pytest` pass (`10/10` negative tests), `1,490` lượt chạy E1–E4 lưu đầy đủ không cherry-pick. | **Đã khắc phục** |
| **3** | Gộp *Vulnerability Scanning* & *Patch Management* thành quy trình tĩnh (Trang 4) | Tách và định lượng bằng `CVSS × EPSS` + `Patch-Age` ($\tau = 365\text{d}$): đạt $\text{DR}_a = 8.27\times$ và $\text{DR}_b = 14.26\times$ so với `1.04×`/`1.16×` ở `B0_CVSS_Sum` (`p_holm ≤ 4.90e-32`). | **Đã khắc phục** |
| **4** | Không chuẩn hóa quy mô/mật độ thành phần hạ tầng (Trang 9) | Chênh lệch kích thước mẫu `71.36×` (`11` vs `785` gói) được nén qua $\ln(1+N_{\text{pkg}})$ + trụ `Density`; Ablation `A3_No_Density` chứng minh bỏ chuẩn hóa làm `v14_grafana` sụt từ `84.62` xuống `37.06`. | **Đã khắc phục** |
| **5** | Trọng số gán tĩnh thủ công, thiếu phân tích độ nhạy & Ablation (Trang 8) | Kiểm định 150 lượt nhiễu trọng số ($\Delta w = \pm 0.05$): $\rho = 0.9982$ [0.9980, 0.9983], $\tau = 0.9872$; Ablation `A1`–`A3` chỉ rõ đóng góp riêng của EPSS (`-7` hạng ở `v17_node_slim`) & Patch-Age (`-7` hạng ở `v12_nats`). | **Đã khắc phục** |
| **6** | Chu kỳ kiểm toán 6–12 tháng chậm trễ (Trang 6–7) | Pipeline end-to-end chạy lại toàn bộ 20 vendors trong **`5.98s`** (hồi quy `313.9 ms/vendor`, ngoại suy `~30.7s` cho 100 images), hỗ trợ giám sát liên tục trong CI/CD. | **Đã khắc phục** |
