# Đặc tả Thiết kế Toán học & Tiêu chí Thành công (Khóa trước tại Phase 2) — DT143 (H-VRS)

> **Cam kết chống *post-hoc tuning*:** Toàn bộ công thức, quy tắc xử lý dữ liệu khuyết thiếu, tham số $\tau, k, w_1, w_2, w_3$, cấu hình Ablation và tiêu chí đánh giá được khóa cứng tại tệp [`configs/scoring_config.json`](../configs/scoring_config.json) trước khi triển khai mã nguồn ở Phase 3 và thực nghiệm ở Phase 4.

---

## 1. Quy tắc Xử lý Dữ liệu Biên & Khuyết thiếu (*Defensive Data Policy*)

1. **Gom nhóm lỗ hổng duy nhất theo vendor (`unique CVE per vendor`):**
   Nếu nhiều gói trong cùng một container image khớp cùng một `cve_id`, lỗ hổng đó chỉ được tính **một lần** vào tập $\mathcal{C}(v)$ khi chấm điểm vendor nhằm tránh nhân bản điểm phạt một CVE chia sẻ giữa các sub-package. Số lượng gói bị ảnh hưởng (`affected_package_count`) vẫn được lưu lại để phục vụ giải thích (*explainability*).
2. **CVE thiếu CVSS (`missing`):**
   Theo EDA, có `15,772` (`4.517%`) CVE (chủ yếu phát sinh năm 2025–2026) chưa có điểm CVSS. Hệ thống **tuyệt đối không gán `0.0` im lặng**: các CVE này được loại khỏi tập tính toán CVSS $\mathcal{U}(v)$, đồng thời **bắt buộc ghi nhận và xuất báo cáo `unscored_cve_count` và `unscored_cve_ratio`** cho từng vendor.
3. **CVE thiếu EPSS (`epss_missing`):**
   Dù dữ liệu thực Phase 1 đạt 100% độ phủ EPSS trên NVD 2015–2026, để đảm bảo an toàn khi kiểm thử biên hoặc dữ liệu mở rộng, mọi CVE thiếu EPSS đều được gắn cờ `epss_missing = true` và áp dụng giá trị *prior* bảo thủ là **trung vị EPSS của đúng băng mức độ CVSS từ EDA**:
   - `Critical (≥ 9.0)`: `0.01079`
   - `High (7.0–8.9)`: `0.00564`
   - `Medium (4.0–6.9)`: `0.00385`
   - `Low (< 4.0)`: `0.00272`
   - `Fallback chung`: `0.00484`
4. **Định nghĩa tuổi phơi nhiễm / bản vá (`patch_age_days`):**
   $$\Delta t(c) = \max\left(0.0,\; \frac{T_{\text{assessment}} - \text{published}(c)}{86400}\right) \quad (\text{ngày})$$
   - Sử dụng trường `cves.published` của NIST NVD làm chuẩn **Exposure / Patch-Age Proxy** thống nhất giữa mọi vendor, tránh sai lệch khi các hệ sinh thái (`deb`, `rpm`, `apk`, `go-module`, `npm`) không có định dạng ngày phát hành bản vá đồng nhất.
   - Bắt buộc thực thi bộ lọc chống rò rỉ tương lai: mọi bản ghi kiểm thử có `published > T_assessment` đều bị từ chối/cảnh báo.
5. **Bảo vệ chia cho 0 & biên số học:**
   Đặt $N_{\text{pkg}}(v) = \max(N_{\text{dedup\_pkgs}}(v), 1)$ nên $\ln(1 + N_{\text{pkg}}(v)) \ge \ln(2) > 0$. Mọi điểm thành phần $D_k(v)$ được chặn biên $[0.0, 1.0]$ và điểm cuối cùng chặn biên $[0.0, 100.0]$.

---

## 2. Công thức Chính thức: Baseline & H-VRS

Quy ước chung: **Thang điểm `[0, 100]`, điểm càng cao càng an toàn** (`100.0` = không phát hiện lỗ hổng rủi ro; `0.0` = rủi ro bão hòa tối đa).

### 2.1. Các mô hình Baseline đơn chỉ số
- **Baseline `B0_CVSS_Sum` (Cộng dồn gánh nặng CVSS thuần túy):**
  $$B_0(v) = 100 \times \exp\left(-\frac{\sum_{c \in \mathcal{U}(v)} \frac{\text{CVSS}(c)}{10}}{K_{\text{base}}}\right), \qquad K_{\text{base}} = 10.0$$
  *(Không dùng EPSS, không dùng Patch-Age, không chuẩn hóa kích thước $N_{\text{pkg}}$; đồng thời ghi nhận `raw_cvss_sum` để so sánh thứ hạng trực tiếp).*
- **Baseline `B1_CVSS_Mean` (Trung bình cộng mức nghiêm trọng CVSS):**
  $$B_1(v) = \begin{cases} 100.0 & \text{nếu } |\mathcal{U}(v)| = 0 \\ 100 \times \left(1 - \frac{1}{|\mathcal{U}(v)|} \sum_{c \in \mathcal{U}(v)} \frac{\text{CVSS}(c)}{10}\right) & \text{nếu } |\mathcal{U}(v)| > 0 \end{cases}$$

### 2.2. Mô hình Đề xuất `H-VRS` (Hierarchical Vendor Risk Scoring)
Cấu trúc phân cấp 3 trụ cột kế thừa nguyên lý tổng hợp đa tầng từ *Liu et al. (2025)* (`tyaf020`):
$$\text{H-VRS}(v) = 100 \times \left(1 - \left[ w_1 D_{\text{exploit}}(v) + w_2 D_{\text{patch}}(v) + w_3 D_{\text{density}}(v) \right]\right)$$

Trong đó hệ số chuẩn hóa kích thước logarit là $S(v) = \ln(1 + \max(N_{\text{dedup\_pkgs}}(v), 1))$ (nén độ lệch $71.4\times$ giữa `v12_nats` và `v14_grafana` về tỷ lệ hợp lý $\approx 2.68\times$):

1. **Trụ cột 1 — Exploitability Exposure $D_{\text{exploit}}(v) \in [0, 1]$ (`w1 = 0.45`):**
   $$E_{\text{raw}}(v) = \frac{\sum_{c \in \mathcal{U}(v)} \left(\frac{\text{CVSS}(c)}{10}\right) \cdot \text{EPSS}_{\text{eff}}(c)}{S(v)}, \qquad D_{\text{exploit}}(v) = 1 - \exp\left(-\frac{E_{\text{raw}}(v)}{k_{\text{exp}}}\right)$$
   với $k_{\text{exp}} = 0.50$.
2. **Trụ cột 2 — Time-Decayed Patch-Age Posture $D_{\text{patch}}(v) \in [0, 1]$ (`w2 = 0.35`):**
   Từ kết quả EDA (33.1% CVE trong vòng $\le 365$ ngày, 66.9% tồn đọng $> 1$ năm), khóa $\tau = 365.0$ ngày:
   $$P_{\text{raw}}(v) = \frac{\sum_{c \in \mathcal{U}(v)} \left(\frac{\text{CVSS}(c)}{10}\right) \cdot \left(0.25 + 0.75 \cdot \text{EPSS}_{\text{eff}}(c)\right) \cdot \left(1 - e^{-\Delta t(c)/\tau}\right)}{S(v)}, \qquad D_{\text{patch}}(v) = 1 - \exp\left(-\frac{P_{\text{raw}}(v)}{k_{\text{patch}}}\right)$$
   với $k_{\text{patch}} = 1.50$. Lỗ hổng mới công bố ($\Delta t \to 0$) chịu phạt tuổi vá gần 0, còn lỗ hổng tồn đọng lâu có EPSS cao bị phạt tăng dần tiệm cận bão hòa.
3. **Trụ cột 3 — Vulnerability Density & Hygiene $D_{\text{density}}(v) \in [0, 1]$ (`w3 = 0.20`):**
   $$\rho_{\text{pkg}}(v) = \frac{N_{\text{vuln\_pkgs}}(v)}{\max(N_{\text{dedup\_pkgs}}(v), 1)}, \qquad D_{\text{density}}(v) = 1 - \exp\left(-\frac{\rho_{\text{pkg}}(v)}{k_{\text{den}}}\right)$$
   với $k_{\text{den}} = 0.25$, phản ánh tỷ lệ bề mặt gói phần mềm thực sự bị ảnh hưởng trên tổng số gói SBOM.

4. **Phân rã giải thích cộng tính (*Exact Additive Attribution*):**
   $$\text{penalty}_k(v) = 100 \times w_k D_k(v) \quad (k \in \{1, 2, 3\}), \qquad \text{H-VRS}(v) = 100 - \sum_{k=1}^{3} \text{penalty}_k(v)$$

---

## 3. Ma trận Biến thể Ablation (Trọng số tái chuẩn hóa tổng $= 1.0$)

| Mã biến thể | Thành phần loại bỏ | $w_1$ | $w_2$ | $w_3$ | Tổng trọng số |
|---|---|---:|---:|---:|---:|
| `H_VRS_Full` | *(Đầy đủ 3 trụ cột)* | `0.4500` | `0.3500` | `0.2000` | `1.0000` |
| `A1_No_EPSS` | Bỏ EPSS ($\text{EPSS}_{\text{eff}} \equiv 1.0$) | `0.4500` | `0.3500` | `0.2000` | `1.0000` |
| `A2_No_PatchAge` | Bỏ $D_{\text{patch}}$ ($w_2 = 0$) | `0.6923` | `0.0000` | `0.3077` | `1.0000` |
| `A3_No_Density` | Bỏ chuẩn hóa kích thước ($S \equiv 1.0$) & $D_{\text{density}}$ ($w_3 = 0$) | `0.5625` | `0.4375` | `0.0000` | `1.0000` |

---

## 4. Tiêu chí Thành công Đăng ký trước (*Pre-Registered Success Criteria*)

1. **Độ ổn định Xếp hạng (*Ranking Stability*):**
   Dưới nhiễu trọng số ($\Delta w = \pm 0.05$) và bootstrap / nhiễu EPSS ($\sigma = 0.01$) trên **5 seed cố định** `[42, 101, 202, 303, 404]`, xếp hạng H-VRS phải đạt **Spearman $\rho \ge 0.85$** và **Kendall $\tau \ge 0.75$**.
2. **Giảm Phạt sai (*False Penalization Reduction*):**
   Trong thực nghiệm tiêm lỗ hổng kiểm chứng (`CVSS ≥ 8.0`, `EPSS < 0.01`, mới công bố $\le 7$ ngày), H-VRS phải giảm có ý nghĩa thống kê ($p < 0.05$ qua kiểm định Wilcoxon / 95% Bootstrap CI) mức sụt giảm điểm/thứ hạng oan so với `B0_CVSS_Sum`.
3. **Độ trung thực Giải thích (*Explainability Fidelity*):**
   Sai số phân rã cộng tính $\left|\sum_{k=1}^3 \text{penalty}_k(v) - (100 - \text{H-VRS}(v))\right| < 10^{-6}$ trên 100% vendor và truy xuất được Top-5 CVE đóng góp rủi ro lớn nhất mỗi vendor.
4. **Hiệu năng Thực thi:**
   Toàn bộ pipeline enrichment + scoring cho 20 vendors hoàn tất trong **$< 60$ giây**, peak RAM **$< 1\text{ GB}$**.
