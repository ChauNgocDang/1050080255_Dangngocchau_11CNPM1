# Báo cáo Chất lượng Dữ liệu Phase 1 — Đồ án DT143 (H-VRS)

- **Mốc thời gian chống rò rỉ dữ liệu (`T_assessment`):** `2026-12-06T20:01:32.427176+00:00`
- **Thời điểm tổng hợp báo cáo (UTC):** `2026-12-06T20:17:48.640726+00:00`

## 1. Thống kê Dữ liệu NIST NVD JSON 2.0 (2015–2026)

| Chỉ số | Giá trị |
|---|---|
| Số feed theo năm đã xử lý | 12 (2015–2026) |
| Tổng bản ghi CVE thô | 365,655 |
| Trùng lặp giữa các feed đã hợp nhất | 0 |
| CVE trạng thái `REJECTED` đã loại bỏ | 16,467 |
| **CVE hợp lệ sau làm sạch (`active_unique_cves`)** | **349,188** |
| Phân bổ CVSS nguồn (v3.1 / v3.0 / v2.0) | 285,229 / 42,622 / 5,565 |
| CVE thiếu CVSS (được gắn nhãn `missing`) | 15,772 (4.517%) |
| Tổng dòng ánh xạ CPE (`vulnerable = true`) | 1,773,784 |
| Dải thời gian `published` | `2015-01-07T19:59:05.107` → `2026-12-06T06:17:15.460` |

## 2. Thống kê Dữ liệu FIRST EPSS

| Chỉ số | Giá trị |
|---|---|
| Phiên bản mô hình (`model_version`) | `v2026.06.15` |
| Ngày chốt điểm (`score_date`) | `2026-12-06T12:03:03Z` |
| Tổng số CVE có điểm EPSS | 419,895 (thô: 419,895) |
| CVE NVD hợp lệ có đối chiếu EPSS | 349,188 |
| CVE NVD hợp lệ thiếu điểm EPSS | 0 (0.0%) |

## 3. Thống kê Kiểm kê SBOM trên 20 Docker Images

- **Tổng số gói thô:** 5,153 → **Sau loại trùng:** 3,614 (loại 1,539 bản ghi trùng).
- **Tỷ lệ gói có CPE:** 3,484/3,614 (**96.4%**).
- **Phân bổ hệ sinh thái gói:** `{"apk": 95, "binary": 17, "deb": 1516, "go-module": 1635, "java-archive": 2, "npm": 205, "php-pear": 5, "python": 22, "rpm": 117}`

| Vendor ID | Nhóm | Image | Gói thô | Sau loại trùng | Có CPE | Phủ CPE (%) | Hệ sinh thái chính |
|---|---|---|---:|---:|---:|---:|---|
| `v01_nginx` | `web_proxy` | `nginx:latest` | 153 | 153 | 153 | 100.0% | deb:152, java-archive:1 |
| `v02_httpd` | `web_proxy` | `httpd:latest` | 113 | 113 | 113 | 100.0% | binary:1, deb:112 |
| `v03_caddy` | `web_proxy` | `caddy:latest` | 181 | 181 | 171 | 94.48% | apk:32, go-module:149 |
| `v04_traefik` | `web_proxy` | `traefik:latest` | 387 | 387 | 363 | 93.8% | apk:18, go-module:369 |
| `v05_haproxy` | `web_proxy` | `haproxy:latest` | 84 | 84 | 84 | 100.0% | binary:1, deb:83 |
| `v06_postgres` | `databases` | `postgres:latest` | 152 | 152 | 152 | 100.0% | deb:148, go-module:4 |
| `v07_mysql` | `databases` | `mysql:latest` | 149 | 149 | 149 | 100.0% | go-module:4, npm:7, python:21, rpm:117 |
| `v08_mariadb` | `databases` | `mariadb:latest` | 166 | 166 | 164 | 98.8% | deb:151, go-module:15 |
| `v09_mongo` | `databases` | `mongo:latest` | 366 | 176 | 174 | 98.86% | deb:131, go-module:44, npm:1 |
| `v10_redis` | `databases` | `redis:latest` | 79 | 79 | 79 | 100.0% | binary:1, deb:78 |
| `v11_rabbitmq` | `infra_observability` | `rabbitmq:latest` | 107 | 107 | 105 | 98.13% | binary:2, deb:92, go-module:13 |
| `v12_nats` | `infra_observability` | `nats:latest` | 11 | 11 | 11 | 100.0% | go-module:11 |
| `v13_memcached` | `infra_observability` | `memcached:latest` | 83 | 83 | 83 | 100.0% | binary:1, deb:82 |
| `v14_grafana` | `infra_observability` | `grafana/grafana:latest` | 1902 | 785 | 734 | 93.5% | apk:29, binary:1, go-module:752, npm:3 |
| `v15_prometheus` | `infra_observability` | `prom/prometheus:latest` | 442 | 244 | 226 | 92.62% | binary:1, go-module:243 |
| `v16_python_slim` | `language_runtimes` | `python:3.12-slim` | 95 | 90 | 90 | 100.0% | binary:2, deb:87, python:1 |
| `v17_node_slim` | `language_runtimes` | `node:20-slim` | 293 | 282 | 282 | 100.0% | binary:1, deb:88, npm:193 |
| `v18_golang_alpine` | `language_runtimes` | `golang:1.22-alpine` | 56 | 38 | 19 | 50.0% | apk:16, binary:1, go-module:20, npm:1 |
| `v19_temurin_jre` | `language_runtimes` | `eclipse-temurin:21-jre` | 153 | 153 | 151 | 98.69% | binary:1, deb:140, go-module:11, java-archive:1 |
| `v20_php_fpm` | `language_runtimes` | `php:8.3-fpm` | 181 | 181 | 181 | 100.0% | binary:4, deb:172, php-pear:5 |
