# Phạm vi Nghiên cứu & Khung Toán học Sơ bộ — Đồ án DT143 (H-VRS)

## 1. Bối cảnh & Mục tiêu
Đồ án **DT143** xây dựng và kiểm chứng mô hình chấm điểm bảo mật nhà cung cấp phần mềm đa chỉ số phân cấp (**Hierarchical Vendor Risk Scoring — H-VRS**) dựa trên dữ liệu thực chứng công khai:
- **SBOM (Software Bill of Materials):** Trích xuất trực tiếp từ Docker container images công khai bằng `anchore/syft` (cố định tag và SHA-256 digest).
- **NIST NVD JSON 2.0:** Cơ sở dữ liệu lỗ hổng CVE, điểm CVSS v3.x, cấu hình CPE và ngày công bố/cập nhật (`published`, `lastModified`).
- **FIRST EPSS:** Xác suất lỗ hổng bị khai thác trong thực tế trong vòng 30 ngày (`epss`, `percentile`).

Mục tiêu cốt lõi là chuyển hóa tư duy đánh giá phân cấp từ bài báo nền tảng **Liu et al. (2025)** (*Journal of Cybersecurity*, DOI: `10.1093/cybsec/tyaf020`) — vốn dựa trên khảo sát chuyên gia Delphi và bảng hỏi quản trị (CSMPA) — sang **đánh giá định lượng tự động, tái lập được, dựa trên bằng chứng phần mềm (evidence-driven)**.

---

## 2. Câu hỏi Nghiên cứu (Research Questions)

- **RQ1 (Giảm thiểu Phạt sai — False Penalization Reduction):**
  Việc kết hợp xác suất khai thác thực tế (EPSS), hàm suy giảm/tích lũy theo tuổi lỗ hổng chưa vá (Time-Decayed Patch-Age), và chuẩn hóa theo mật độ gói phần mềm (Density Normalization) trong H-VRS có làm giảm hiện tượng phạt sai (*false penalization*) đối với các vendor có nhiều CVE điểm CVSS cao nhưng xác suất khai thác thấp hoặc kích thước SBOM lớn so với mô hình Baseline chỉ dựa trên CVSS đơn thuần hay không?

- **RQ2 (Độ ổn định Xếp hạng & Tính Giải thích — Ranking Stability & Explainability):**
  Bảng xếp hạng các vendor của H-VRS thể hiện độ ổn định như thế nào trước biến động tham số/mẫu (đo bằng tương quan thứ bậc Spearman $\rho$ và Kendall $\tau$), và cấu trúc phân cấp đa trụ cột có cung cấp khả năng giải thích rõ ràng (phân rã đóng góp rủi ro từ mức độ phơi nhiễm khai thác, tuổi tồn đọng bản vá, và mật độ thành phần) cho từng vendor hay không?

- **RQ3 (Đóng góp Từng thành phần — Ablation Study):**
  Trong nghiên cứu cắt bỏ (*ablation study*), từng thành phần của H-VRS — bao gồm (i) trọng số EPSS, (ii) yếu tố Patch-Age, và (iii) chuẩn hóa mật độ gói — đóng góp cụ thể như thế nào vào sự dịch chuyển thứ hạng, độ phân tách giữa các nhóm công nghệ, và việc loại bỏ thiên lệch kích thước (*size bias*)?

---

## 3. Các Giả thuyết Kiểm chứng (Hypotheses)

- **H1 (Giả thuyết Giảm thiên lệch kích thước & Phạt sai):**
  Khi áp dụng trọng số EPSS và chuẩn hóa mật độ thành phần ($N_{\text{pkg}}$), các image có số lượng gói lớn nhưng ít lỗ hổng có khả năng khai thác thực tế cao sẽ giảm mức rủi ro tương đối và dịch chuyển thứ hạng hợp lý hơn so với Baseline CVSS thuần túy (kiểm định qua tương quan giữa điểm rủi ro và $N_{\text{pkg}}$, cũng như tỷ lệ đảo hạng ở nhóm CVSS cao / EPSS thấp).

- **H2 (Giả thuyết Độ nhạy Thời gian Tồn đọng Vá lỗi):**
  Thành phần Time-Decayed Patch-Age giúp phân tách có ý nghĩa giữa các vendor/image tồn đọng lỗ hổng lâu ngày chưa được cập nhật với các vendor có vòng đời phát hành và cập nhật nhanh, tạo ra sự phân biệt ngay cả khi hai image có tổng điểm CVSS×EPSS tương đương.

- **H3 (Giả thuyết Đóng góp Không thể thay thế qua Ablation):**
  Việc loại bỏ bất kỳ thành phần nào trong ba trụ cột (EPSS, Patch-Age, Density Normalization) đều làm thay đổi đáng kể phân phối điểm hoặc làm tái xuất hiện hiện tượng phạt sai/thiên lệch kích thước, chứng minh rằng mô hình đầy đủ H-VRS đạt sự cân bằng tốt hơn các biến thể rút gọn.

---

## 4. Tập Dữ liệu Đánh giá: 20 Vendor/Container Images Mẫu

Tập mẫu gồm **20 public official/open-source Docker images** (sẽ được khóa cứng `pinned_tag` và `SHA-256 digest` tại Phase 1 trong `configs/vendors_lock.json`), chia đều thành **4 nhóm chức năng** (5 images/nhóm) để đảm bảo tính đa dạng kiến trúc và so sánh công bằng theo nhóm:

| Nhóm chức năng | Mã nhóm | Danh sách 5 Docker Images |
|---|---|---|
| **Nhóm 1: Web Servers & Reverse Proxies** | `web_proxy` | `nginx`, `httpd`, `caddy`, `traefik`, `haproxy` |
| **Nhóm 2: Databases & Key-Value Stores** | `databases` | `postgres`, `mysql`, `mariadb`, `mongo`, `redis` |
| **Nhóm 3: Messaging, Caching & Observability** | `infra_observability` | `rabbitmq`, `nats`, `memcached`, `grafana/grafana`, `prom/prometheus` |
| **Nhóm 4: Language Runtimes & Execution Environments** | `language_runtimes` | `python:3.12-slim`, `node:20-slim`, `golang:1.22-alpine`, `eclipse-temurin:21-jre`, `php:8.3-fpm` |

> **Giới hạn đạo đức & phạm vi:** Toàn bộ phân tích chỉ thực hiện offline/local trên các public container images và dữ liệu công khai (NVD, EPSS); tuyệt đối không quét hay thăm dò bất kỳ hạ tầng mạng thực tế nào.

---

## 5. Đặc tả Khung Toán học Sơ bộ

Cho một vendor/image $v \in \mathcal{V}$, sau khi trích xuất SBOM với tổng số gói phần mềm $N_{\text{pkg}}(v) \ge 0$ và đối chiếu ra tập lỗ hổng hợp lệ $\mathcal{C}(v)$:

### 5.1. Mô hình Baseline (CVSS Đơn chỉ số)
Mô hình đối chứng phản ánh cách tiếp cận phổ biến chỉ dựa vào mức độ nghiêm trọng lý thuyết (CVSS v3.x Base Score $\in [0, 10]$):
- **Baseline-Sum:**
  $$R_{\text{base-sum}}(v) = \sum_{c \in \mathcal{C}(v)} \text{CVSS}(c)$$
- **Baseline-Mean / Max (đối chiếu bổ sung):**
  $$R_{\text{base-mean}}(v) = \frac{1}{\max(|\mathcal{C}(v)|, 1)} \sum_{c \in \mathcal{C}(v)} \text{CVSS}(c), \qquad R_{\text{base-max}}(v) = \max_{c \in \mathcal{C}(v)} \text{CVSS}(c)$$
*(Nhược điểm lý thuyết: Không phân biệt xác suất bị khai thác thực tế, không tính độ trễ tồn đọng theo thời gian, và dễ bị chi phối bởi số lượng gói cài đặt của image.)*

### 5.2. Mô hình Đề xuất H-VRS (Hierarchical Vendor Risk Scoring)
Mô hình H-VRS tổng hợp theo cấu trúc phân cấp gồm **3 tầng**: *(1) Mức lỗ hổng (CVE-level)* $\rightarrow$ *(2) 3 Trụ cột thành phần (Dimension-level)* $\rightarrow$ *(3) Điểm tổng hợp nhà cung cấp (Vendor-level)*.

1. **Rủi ro từng lỗ hổng có trọng số khai thác & thời gian (CVE-level Effective Risk):**
   Với mỗi CVE $c \in \mathcal{C}(v)$:
   $$s_{\text{cvss}}(c) = \frac{\text{CVSS}(c)}{10} \in [0, 1], \qquad p_{\text{epss}}(c) \in [0, 1]$$
   Hệ số thời gian tồn đọng (**Time-Decayed Patch-Age Factor**), với $\Delta t(c) \ge 0$ là số ngày kể từ ngày công bố lỗ hổng (hoặc ngày phát hành bản vá tham chiếu) đến mốc snapshot $T_{\text{ref}}$:
   $$\Phi(\Delta t(c)) = 1 + \alpha \cdot \left(1 - e^{-\lambda \cdot \Delta t(c)}\right), \qquad \alpha \ge 0,\; \lambda > 0$$
   *(Lưu ý kỹ thuật: Mọi trường hợp thiếu `EPSS` hoặc thiếu ngày `published` đều được ghi log tường minh và đánh dấu cờ chất lượng dữ liệu `missing_epss` / `missing_date`, tuyệt đối không gán `0` im lặng.)*

   Rủi ro hiệu dụng của lỗ hổng $c$:
   $$r_{\text{eff}}(c) = s_{\text{cvss}}(c) \cdot p_{\text{epss}}(c) \cdot \Phi(\Delta t(c))$$

2. **Chuẩn hóa theo mật độ thành phần (Density Normalization):**
   Để tránh phạt sai các image có hệ sinh thái gói lớn (ví dụ runtime đầy đủ so với scratch/alpine tối giản), tổng rủi ro được chuẩn hóa theo số lượng gói thực tế từ SBOM:
   $$D_{\text{norm}}(v) = \frac{\sum_{c \in \mathcal{C}(v)} r_{\text{eff}}(c)}{\max\left(N_{\text{pkg}}(v),\, 1\right)^{\gamma}}, \qquad \gamma \in [0, 1]$$
   *(Trong Phase 2 & Phase 3 sẽ cố định tham số trước khi chạy thực nghiệm và khảo sát độ nhạy của $\gamma, \lambda, \alpha$ mà không chọn lọc hậu kiểm.)*

3. **Tổng hợp phân cấp 3 trụ cột (Hierarchical Aggregation):**
   - **Trụ cột 1 — Exploitability Exposure ($E_{\text{exp}}$):** Điểm rủi ro kỳ vọng dựa trên $\text{CVSS} \times \text{EPSS}$ đã chuẩn hóa mật độ.
   - **Trụ cột 2 — Patch-Age Posture ($E_{\text{age}}$):** Thành phần phạt gia tăng phản ánh gánh nặng tồn đọng lỗ hổng theo thời gian.
   - **Trụ cột 3 — Vulnerability Density & Hygiene ($E_{\text{den}}$):** Tỷ lệ thành phần bị ảnh hưởng trên tổng số gói SBOM:
     $$\rho_{\text{vuln}}(v) = \frac{N_{\text{vuln\_pkg}}(v)}{\max(N_{\text{pkg}}(v), 1)}$$

   Điểm rủi ro tổng hợp được chuẩn hóa về thang $[0, 100]$ qua hàm nén đơn điệu (ví dụ ánh xạ logistic/saturating hoặc min-max có chặn biên dựa trên ngưỡng tham chiếu cố định) để cho ra:
   $$\text{H-VRS Risk}(v) \in [0, 100], \qquad \text{H-VRS Security Score}(v) = 100 - \text{H-VRS Risk}(v)$$

### 5.3. Ma trận Biến thể Ablation (Dự kiến cho Phase 3–4)
| Mã cấu hình | Thành phần kích hoạt | Mục đích kiểm chứng |
|---|---|---|
| `B0_CVSS_Only` | Chỉ CVSS (Baseline) | Đối chiếu chuẩn truyền thống |
| `A1_No_EPSS` | CVSS + Patch-Age + Density (bỏ EPSS) | Đo đóng góp của xác suất khai thác EPSS (RQ1, RQ3) |
| `A2_No_PatchAge` | CVSS × EPSS + Density (bỏ Patch-Age) | Đo đóng góp của yếu tố thời gian tồn đọng (H2, RQ3) |
| `A3_No_Density` | CVSS × EPSS + Patch-Age (bỏ chuẩn hóa mật độ) | Đo thiên lệch kích thước gói (H1, RQ3) |
| `H_VRS_Full` | Đầy đủ CVSS × EPSS + Patch-Age + Density | Mô hình đề xuất hoàn chỉnh |
