# Phiếu Tái lập Bài báo Nền tảng (`tyaf020`) — Đồ án DT143

> **Nguyên tắc biên soạn:** Mọi thông tin về bài báo gốc được trích xuất trực tiếp từ toàn văn 10 trang của tệp `docs/references/tyaf020.pdf`. Các mục liên kết sang đồ án DT143 được tách bạch rõ ràng tại Mục 7 (*Tái lập có chọn lọc & Định hướng khắc phục*).

---

## 1. Thông tin Bài báo

| Thuộc tính | Chi tiết trích từ `tyaf020.pdf` |
|---|---|
| **Tiêu đề** | *Toward effective cybersecurity management: a hierarchical process model with performance assessment* |
| **Tác giả** | Marina Liu (Deakin University), Malcolm Shore (Deakin University), William Yeoh (Hong Kong Metropolitan University), Frank Jiang (Deakin University), Sherali Zeadally (University of Kentucky; Imam Abdulrahman bin Faisal University) |
| **Tạp chí / Năm** | *Journal of Cybersecurity*, Volume 11, Issue 1, 2025, Article ID `tyaf020` |
| **DOI** | `10.1093/cybsec/tyaf020` (`https://doi.org/10.1093/cybsec/tyaf020`) |
| **Mốc xử lý bài báo** | Received: 10 October 2024; Revised: 25 April 2025; Accepted: 15 July 2025 (Trang 1) |
| **Từ khóa** | `cybersecurity management`; `process model`; `maturity`; `effectiveness measurement`; `Delphi study` (Trang 1) |

---

## 2. Bài toán & Câu hỏi Nghiên cứu của Paper

### 2.1. Bài toán nghiên cứu (Trang 1–2, mục *Introduction* & *Research background*)
1. **Sự bất cập của ISMS truyền thống:** Cách tiếp cận truyền thống là xây dựng Hệ thống Quản lý An toàn Thông tin (*Information Security Management System — ISMS*) dựa trên một hoặc vài tiêu chuẩn như ISO 27001 hoặc NIST SP 800-53 theo hướng *control-driven, compliance-first* (tập trung vào tuân thủ danh mục kiểm soát). Trước sự tiến hóa nhanh của các mối đe dọa trên không gian mạng, cách tiếp cận này không còn đáp ứng đủ yêu cầu của một chương trình an ninh mạng hiện đại (*Cybersecurity Management System — CSMS*) (Trang 1–2).
2. **Sự phân mảnh giữa các tiêu chuẩn:** Các khung/chuẩn hiện hành (COBIT, NIST CSF, ISM3, ISO 27022) khác nhau về cấu trúc, mục tiêu, thuật ngữ và khái niệm, khiến việc tích hợp đa chuẩn tốn nhiều thời gian và nguồn lực (Trang 2, 9).
3. **Thiếu mô hình phân cấp & thiếu đo lường kép:** Chưa có một mô hình an ninh mạng phân cấp phổ quát kết nối rõ ràng chương trình an ninh mạng với mục tiêu kinh doanh, đồng thời kết hợp cả đo lường **độ trưởng thành quy trình (*process maturity*)** và **hiệu quả kiểm soát (*control effectiveness*)** (Trang 2).

### 2.2. Mục tiêu / Câu hỏi nghiên cứu chính của paper (Trang 1–2, 4)
- **Vấn đề 1:** Làm thế nào tổng hợp các tiêu chuẩn quản trị/an ninh phổ biến (COBIT, NIST CSF, ISM3, ISO 27022) và đạt đồng thuận chuyên gia để xác định bộ quy trình an ninh mạng cốt lõi theo cấu trúc phân tầng (*strategic, tactical, operational*)?
- **Vấn đề 2:** Làm thế nào kết hợp đánh giá *process maturity* và *control effectiveness* dựa trên *security attributes* (gắn với mục tiêu kinh doanh) vào một công cụ đánh giá thống nhất (**CSMPA**)?

---

## 3. Các Giả định Chính (kèm trích dẫn Trang/Mục từ PDF)

1. **Phân biệt *Information Security* và *Cybersecurity* (Trang 1–2, mục *Introduction*):**
   Bài báo giả định hai khái niệm này giao thoa nhưng **không đồng nghĩa**: *information security* tập trung bảo vệ các thuộc tính bảo mật của thông tin (CIA), còn *cybersecurity* bảo vệ chính không gian mạng, các thực thể hoạt động trong đó và mọi tài sản có thể truy cập qua không gian mạng; do đó tổ chức cần chuyển dịch từ ISMS sang CSMS.
2. **Đo *Process Maturity* đơn lẻ là chưa đủ (Trang 2, mục *Introduction*; Trang 3, mục *Measuring maturity* & *Measuring effectiveness*):**
   Độ trưởng thành quy trình giúp nhận diện điểm mạnh/yếu và mức độ tin cậy của quy trình, nhưng **không phản ánh đủ hiệu quả thực tế của các biện pháp kiểm soát (*security controls*)** bên trong quy trình đó. Vì vậy cần mô hình đo lường kép (*dual-measurement approach*: maturity + effectiveness).
3. **Khả năng phân tầng 3 cấp và liên kết mục tiêu kinh doanh qua SABSA (Trang 2, 5, 8, mục *Cybersecurity management process model* & *CSMPA tool*):**
   Quản trị an ninh mạng có thể cấu trúc theo 3 tầng (*Strategic*, *Tactical*, *Operational*) kế thừa từ O-ISM3 [23], và các *security attributes* theo khung *SABSA Enterprise Security Architecture Framework* [47] đóng vai trò ngôn ngữ chung nối mục tiêu kinh doanh (*business objectives*) xuống từng *security control* (Trang 8).
4. **Tính đại diện và cơ chế đồng thuận của phương pháp Modified Delphi (Trang 4, mục *Research methodology*):**
   Giả định rằng phản hồi lặp 3 vòng từ một hội đồng 12 chuyên gia cấp cao (CISO hoặc tương đương, $\ge 10$ năm kinh nghiệm, tuyển chọn qua *snowball sampling*) phản ánh đầy đủ nhu cầu thực tiễn, và ngưỡng thống kê $\text{IQR} \le 1$ cùng $\text{Median} \ge 4$ trên thang Likert 5 điểm là tiêu chí đồng thuận khách quan (dẫn nguồn Gracht [37] và các nghiên cứu [44–46]).
5. **Phân lớp ưu tiên theo nguồn lực & rủi ro (Trang 5, *Table 3*):**
   Giả định các tổ chức có nguồn lực hữu hạn không thể triển khai đồng loạt mọi quy trình ở mức cao nhất, nên cần phân loại quy trình thành *Baseline* (bắt buộc nền tảng), *Risk-informed* (triển khai khi mức rủi ro đòi hỏi) và *Enhanced* (tùy chọn cho mối đe dọa nâng cao).

---

## 4. Pipeline / Mô hình Phân cấp & Công cụ CSMPA

### 4.1. Quy trình xây dựng mô hình (Modified Delphi 3 vòng — Trang 4–5)
```text
[Tổng hợp 4 chuẩn: COBIT, NIST CSF, ISM3, ISO 27022]
        │
        ▼
[Vòng 1: Phỏng vấn bán cấu trúc 12 chuyên gia (~1h/người) + Thematic Analysis]
        │  ──► Thu được 40 quy trình ứng viên
        ▼
[Vòng 2: Chấm điểm Likert (1-5) + Mean, Median, SD, IQR + Chỉnh sửa cấu trúc]
        │  ──► Loại 3 quy trình; tách Security Monitoring & Incident Response;
        │      gộp Vulnerability Scanning + Patch Management -> Vulnerability Management
        ▼
[Vòng 3: Tái đánh giá bởi 10 chuyên gia (tiêu chí IQR <= 1 và Median >= 4)]
        │  ──► Loại Cyber Insurance Management; đổi tên Threat Intelligence
        ▼
[Mô hình cuối: 36 Quy trình (6 Strategic + 11 Tactical + 19 Operational)]
```

### 4.2. Cấu trúc phân cấp 36 quy trình (Trang 5, *Figure 1* & *Table 3*)
- **Tầng Chiến lược (*Strategic* — 6 quy trình):**
  - *Baseline (5):* `Executive Governance`, `Cyber Security Planning`, `CSMS Review`, `Cyber Security Reporting`, `Information Sharing`.
  - *Enhanced (1):* `ESA Maintenance` (*Enterprise Security Architecture Maintenance*).
- **Tầng Chiến thuật (*Tactical* — 11 quy trình):**
  - *Baseline (9):* `Security Policy Management`, `Security Resources Management`, `Cyber Risk Management`, `Supply Chain Management`, `Cyber Security Audits`, `Identity & Access Management`, `Technology Assets Security Records`, `Acquisition Management of Security Products/Services`, `Awareness and Competence Training`.
  - *Enhanced (2):* `Security Process Management`, `Security Design and Delivery`.
- **Tầng Vận hành (*Operational* — 19 quy trình):**
  - *Baseline (11):* `Security Monitoring`, `Incident Response`, `Malware Protection`, `Vulnerability Management`, `Personnel Administration`, `Security Systems Operation`, `Identity Administration`, `Access Administration`, `Backup and Recovery`, `Change Control`, `Certificate Administration`.
  - *Risk-Informed (6):* `Network Zoning`, `Privilege Administration`, `Third Party Remote Access`, `Data Protection`, `Media Sanitisation`, `System Hardening`.
  - *Enhanced (2):* `Threat Intelligence Maintenance`, `Data Forensics`.

### 4.3. Kiến trúc đánh giá của công cụ CSMPA v1.0 (Trang 7–8, *Figure 2* & *Figure 3*)
Công cụ CSMPA (*Cybersecurity Management and Performance Assessment*, liên kết ngoài `shorturl.at/bjFdr`) vận hành hai luồng đánh giá song song:
1. **Đánh giá Độ trưởng thành Quy trình (*Process Maturity* — Trang 7–8, Fig. 2):**
   - Thang 6 cấp: `Non-existent`, `Initial`, `Informal`, `Defined`, `Managed`, `Optimized` (định nghĩa chi tiết được tham chiếu tại *Table D1, Appendix D* trong tài liệu bổ sung).
   - Người đánh giá nhập cấp độ trưởng thành và trọng số (*Importance*, ví dụ `Low`) cho từng quy trình; điểm trưởng thành tổng thể là **trung bình có trọng số (*weighted average*)** của toàn bộ các quy trình.
2. **Đánh giá Hiệu quả Kiểm soát (*Control Effectiveness* — Trang 8, Fig. 3):**
   - Cấu trúc phân cấp trên giao diện CSMPA: `Business → Security → Attribute` và `Process → Control → Attribute`.
   - Mỗi quy trình chứa các *security controls*, mỗi control gắn với một tập *security attributes* (minh họa ở Fig. 3 cho *Security Monitoring*: `Identified`, `Detectable`, `Accurate`, `Error-Free`, `Timely`, `Informed`).
   - Hiệu quả từng attribute được chấm theo thang 5 mức (`Slightly Effective`, `Somewhat Effective`, `Moderately Effective`, `Very Effective`, `Extremely Effective`), sau đó **tổng hợp từ dưới lên (*bottom-up aggregation*)**: `Attributes → Control → Security Process → Overall Effectiveness` (các công thức chi tiết nằm ở *Supplementary material*, trang 14 của user guide).

---

## 5. Dữ liệu & Đối tượng Khảo sát trong Paper

- **Dữ liệu sơ cấp (Trang 4, *Table 2*):** Ý kiến định tính và điểm Likert từ hội đồng **12 chuyên gia an ninh mạng** ở Vòng 1–2 (10 chuyên gia hoàn tất Vòng 3):
  - *Vai trò:* 6 CISO, 3 Cybersecurity Director, 2 Cybersecurity Manager, 1 Chief Technology Officer.
  - *Lĩnh vực:* IT security services (3), IT services (3), Government (2), Public administration and safety (1), Financial services (1), Software (1), Beverage (1), Highways and railways (1).
  - *Thâm niên:* Từ `14+` đến `37+` năm kinh nghiệm.
- **Dữ liệu chuẩn tham chiếu (Trang 2–3, *Table 1*, Trang 5):** Tài liệu chuẩn mực từ COBIT 2019, NIST CSF (1.0/1.1/2.0), O-ISM3 v2.0, ISO 27001:2022, ISO/IEC 27002/27022, ISO 27004, NIST SP 800-53, SSE-CMM.
- **Phạm vi dữ liệu thực tế (Điểm cần lưu ý):** Toàn bộ bài báo **không sử dụng bất kỳ tập dữ liệu kỹ thuật công khai nào** (không có log sự cố, không có CVE/CVSS/EPSS, không có SBOM hay kiểm thử hệ thống/vendor thực tế).

---

## 6. Metric & Kết quả Mục tiêu của Paper

- **Metric chọn lọc Delphi (Trang 4):**
  - Thống kê mô tả Vòng 2: *Mean*, *Median*, *Standard Deviation*, *Interquartile Range (IQR)*.
  - Tiêu chí đồng thuận Vòng 3: $\text{IQR} \le 1$ (trên 50% chuyên gia nằm trong biên độ 1 điểm) và $\text{Median} \ge 4$ trên thang 1–5.
- **Metric của CSMPA (Trang 3, 7–8):**
  - *Overall Process Maturity Level:* Trung bình có trọng số của các quy trình trên thang 6 mức.
  - *Overall Control Effectiveness:* Tổng hợp phân cấp từ điểm hiệu quả các *security attributes* ở mức control lên mức process và toàn chương trình.
- **Kết quả đầu ra của paper (Trang 5, 8–9):**
  - Hoàn thiện mô hình lý thuyết gồm 36 quy trình (6–11–19) phân 3 cấp ưu tiên (*Baseline*, *Risk-informed*, *Enhanced*) cùng bảng ánh xạ 4 chuẩn.
  - Đóng gói phần mềm mẫu CSMPA v1.0 (chưa kèm thí nghiệm đo lường thực chứng trên các tổ chức hay nhà cung cấp cụ thể trong bản PDF chính).

---

## 7. Hạn chế của Paper & Tái lập Có chọn lọc trong Đồ án DT143

### 7.1. Nguyên tắc tái lập có chọn lọc (Selective Replication)
Đồ án DT143 **không** tái lập khảo sát Delphi hay giao diện bảng hỏi quản trị doanh nghiệp của CSMPA. Thay vào đó, DT143 kế thừa **tư duy kiến trúc phân cấp (Hierarchical Aggregation)** và **nguyên lý đo lường đa chiều từ *atomic attributes* $\rightarrow$ *pillars* $\rightarrow$ *overall score*** của `tyaf020`, rồi hiện thực hóa định lượng cho nhánh **đánh giá rủi ro chuỗi cung ứng & lỗ hổng phần mềm** (*Supply Chain Management* + *Vulnerability Management* + *System Hardening*).

### 7.2. Sáu (06) Hạn chế Căn cứ từ PDF & Cách DT143 Khắc phục

| # | Hạn chế rút ra từ `tyaf020.pdf` | Căn cứ cụ thể trong PDF | Cách đồ án DT143 khắc phục / mở rộng |
|---|---|---|---|
| **1** | **Phụ thuộc đánh giá chủ quan & tự khai báo (Questionnaire/Self-report bias):** Khi đánh giá nhà cung cấp (*Supply chain management*), bài báo gợi ý dùng chứng chỉ tuân thủ (SOC 2 Type 2, ISO 27001) và *security questionnaires*; công cụ CSMPA cũng yêu cầu người dùng tự nhập mức maturity và effectiveness thủ công. | Trang 6 (*Supply chain management*); Trang 8 (*Fig. 2–3*, người dùng nhập tay mức maturity và chọn mức hiệu quả). | Tự động hóa thu thập bằng chứng kỹ thuật khách quan: trích xuất **SBOM** trực tiếp từ Docker images công khai bằng `anchore/syft` (cố định SHA-256 digest) và đối chiếu **NIST NVD JSON 2.0**. |
| **2** | **Thiếu thực nghiệm định lượng & công thức hiệu quả bị tách khỏi bản báo cáo chính:** Bài báo không trình bày công thức toán học trong bản PDF chính (đẩy sang *Supplementary material* ngoài link rút gọn) và chưa thực hiện kiểm chứng định lượng trên hệ thống/vendor thực tế. | Trang 8 (*CSMPA tool*: tham chiếu `shorturl.at/bjFdr`, p. 14 user guide); Trang 9 (*Discussions*: tác giả nêu cần *further case studies*). | Công khai đầy đủ công thức H-VRS, mã nguồn mở có unit test (`pytest`), khóa phiên bản toàn bộ công cụ/dữ liệu, và chạy thực nghiệm tái lập trên **20 vendor container images** chia 4 nhóm chức năng. |
| **3** | **Gộp *Vulnerability Scanning* & *Patch Management* thành quy trình tĩnh, thiếu thước đo xác suất khai thác & độ trễ vá lỗi:** Bài báo chỉ giữ *Vulnerability Management* ở mức mô tả quy trình, không có cơ chế định lượng mức độ nguy hiểm thực tế (exploitability) hay thời gian tồn đọng bản vá. | Trang 4 (*Research methodology*, Vòng 2 gộp hai quy trình); toàn văn 10 trang không đề cập CVSS, EPSS hay patch age. | Tách và định lượng hóa bằng **CVSS × FIRST EPSS** (xác suất bị khai thác thực tế trong 30 ngày) kết hợp **Time-Decayed Patch-Age** ($\Phi(\Delta t)$) để phạt nặng các lỗ hổng có nguy cơ khai thác cao tồn đọng lâu ngày. |
| **4** | **Không chuẩn hóa theo quy mô & độ phức tạp thành phần phần mềm (No density/size normalization):** Mô hình mang tính tổng quát (*generic*), chưa xử lý sự chênh lệch quy mô hạ tầng/gói phần mềm giữa các đối tượng đánh giá. | Trang 9 (*Discussions*: thừa nhận mô hình *too broad for small businesses*, *generic rather than tailored to a particular sector or infrastructure architecture*). | Áp dụng **Density Normalization** chuẩn hóa rủi ro theo tổng số gói SBOM ($\max(N_{\text{pkg}}, 1)^{\gamma}$) và phân tầng so sánh theo 4 nhóm chức năng, giúp giảm *false penalization* đối với image nhiều gói nhưng ít lỗ hổng khai thác được. |
| **5** | **Trọng số gán tĩnh/thủ công, thiếu phân tích độ ổn định xếp hạng & đóng góp thành phần:** CSMPA cho phép người dùng chọn trọng số *Importance* thủ công nhưng không kiểm định độ nhạy khi thay đổi trọng số hay đánh giá đóng góp riêng lẻ của từng nhân tố. | Trang 8 (*Fig. 2–3*: trường *Importance: Low* nhập thủ công; *Weighted average* không kèm phân tích độ nhạy). | Thiết lập thực nghiệm **Ablation Study** (`B0_CVSS_Only`, `A1_No_EPSS`, `A2_No_PatchAge`, `A3_No_Density`, `H_VRS_Full`) và kiểm định độ ổn định thứ hạng (Spearman $\rho$, Kendall $\tau$, Bootstrap CI). |
| **6** | **Chu kỳ kiểm toán định kỳ chậm (6–12 tháng) so với tốc độ biến động chuỗi cung ứng:** Các quy trình kiểm toán (*Cybersecurity audits*) và rà soát chính sách trong bài báo vận hành theo chu kỳ bán niên hoặc thường niên, khó bắt kịp lỗ hổng zero-day/N-day phát sinh liên tục. | Trang 6–7 (*Cybersecurity audits*: "annual cycle with internal audits, followed by 6-month external audits"; *Security policy management*: "previous 12 months"). | Xây dựng pipeline tái lập liên tục (*continuous scoring pipeline*): chỉ cần cập nhật snapshot NVD/EPSS hoặc digest image mới là hệ thống tự động tính lại điểm H-VRS và phân rã nguyên nhân theo từng trụ cột. |
