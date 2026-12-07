# HANDOFF — Project 2: Wireshark (DNS, SMTP & Traceroute Analysis)

> **Mục đích file này:** Bàn giao trọn bộ tiến độ, dữ liệu đã kiểm chứng, console log và danh sách việc còn lại để thành viên tiếp theo (và Antigravity trên máy bạn ấy) tiếp nối chính xác 100% mà không phải làm lại từ đầu.

---

## 0. Prompt mẫu để bạn dán thẳng vào Antigravity khi tiếp tục

Copy nguyên đoạn dưới đây dán vào một cuộc trò chuyện Antigravity mới sau khi mở thư mục dự án này:

```text
Hãy đọc @HANDOFF.md và @Project2_Wireshark_HK1_2627.docx (cùng tài liệu tiếng Việt @Project2_Wireshark_HK1_2627_Giai_Thich_Chi_Tiet_VI.pdf nếu cần). Tôi là thành viên nhóm tiếp tục làm nốt Project 2 từ chỗ bạn tôi bàn giao. Hãy xác nhận nhanh tiến độ hiện tại và hướng dẫn tôi thực hiện tiếp Phần 3 (bắt lại Package/traceroute.pcapng trên vEthernet WSL hoặc tcpdump -i eth0), rồi hỗ trợ hoàn thiện báo cáo PDF và đóng gói nộp bài.
```

---

## 1. Tổng quan tiến độ hiện tại

| Hạng mục | Trạng thái | Tệp liên quan trong repo |
|---|---|---|
| **Tài liệu đề bài & giải thích tiếng Việt** | ✅ Hoàn thành | `Project2_Wireshark_HK1_2627.docx`, `Project2_Wireshark_HK1_2627_Giai_Thich_Chi_Tiet_VI.pdf` |
| **Phần 1 — File bắt gói & Console Log** | ✅ Đã kiểm chứng 100% | `Package/dns_udp_tcp.pcapng` + Console Log ở Mục 2 bên dưới |
| **Phần 1 — 10 ảnh bằng chứng (TN 1–5)** | ✅ Đã duyệt 10/10 | `Ảnh 1.1.png` → `Ảnh 1.3.png`, `Ảnh 2.1.png` → `Ảnh 2.3.png`, `Ảnh 4.1.png` → `Ảnh 4.4.png` |
| **Phần 2 — Phân tích `smtp-2026.pcapng`** | ✅ Đã kiểm chứng 100% | `smtp-2026.pcapng` *(⚠️ KHÔNG nộp file này trong `Package/`)* |
| **Phần 2 — 13 ảnh bằng chứng (TN 6–9)** | ✅ Đã duyệt 10/10 | `Ảnh 6.1.png` → `Ảnh 6.3.png`, `Ảnh 7.1.png` → `Ảnh 7.4.png`, `Ảnh 8.1.png` → `Ảnh 8.3.png`, `Ảnh 9.1.png` → `Ảnh 9.3.png` |
| **Phần 3 — File bắt gói `traceroute.pcapng`** | ✅ Đã bắt lại & kiểm chứng 100% | `Package/traceroute.pcapng` + Console Log ở Mục 4 bên dưới |
| **Phần 3 — Ảnh bằng chứng (TN 10–13)** | ✅ Đã duyệt & khoanh đỏ 11/11 | `Ảnh 10.1.png` → `Ảnh 13.1.png` *(đã kiểm chứng khớp `Package/traceroute.pcapng`)* |
| **Báo cáo PDF & Nén ZIP nộp bài** | ⬜ Chưa làm | Xem cấu trúc bắt buộc ở Mục 5 |

---

## 2. Phần 1 — Dữ liệu đã kiểm chứng (`Package/dns_udp_tcp.pcapng`)

> **Không cần bắt lại file hay chụp lại ảnh Phần 1.** Toàn bộ 10 ảnh (`Ảnh 1.1` → `Ảnh 4.4`) đã khoanh đỏ chính xác và khớp 100% với `Package/dns_udp_tcp.pcapng`.

### 2.1 Bản đồ gói tin & Số liệu chính xác (TN 1–5)

- **Thí nghiệm 1 — DNS over UDP (Bước 2 → `8.8.8.8`, ảnh `1.1`, `1.2`, `1.3`):**
  - **Query (`A tuoitre.vn`):** Gói **`1044`** (`t = 49.570773 s`), `172.20.10.2:57897 → 8.8.8.8:53`, `Transaction ID: 0xaa25`, `Flags: 0x0100`, `UDP Length: 36 B` (DNS payload `28 B`), `Frame: 70 B`.
  - **Mã hóa tên miền `tuoitre.vn` (length-prefixed labels):** 12 byte `07 74 75 6f 69 74 72 65 02 76 6e 00` (`[7]tuoitre[2]vn[0]`).
  - **Response:** Gói **`1046`** (`t = 49.755005 s`), `8.8.8.8:53 → 172.20.10.2:57897`, `UDP Length: 84 B` (DNS payload `76 B`), `Frame: 118 B`, `Flags: 0x8180` (`QR=1, Opcode=0, AA=0, TC=0, RD=1, RA=1, RCODE=0`), `3 Answer RRs` (`14.225.10.24`, `123.30.151.125`, `14.225.199.147`, `Type A`, `Class IN`, **`TTL: 300`**).
  - **Thời gian phản hồi:** **`184.23 ms`** (`0.1842325 s`).

- **Thí nghiệm 2 — Ép DNS over TCP (Bước 3, `tcp.stream eq 112`, ảnh `2.1`, `2.2`, `2.3`):**
  - **Bắt tay 3 bước (`53712 → 53`):** `SYN` = **`1208`**, `SYN, ACK` = **`1215`**, `ACK` = **`1217`**.
  - **DNS Query (`0x7d0c`):** Gói **`1218`** (tiền tố 2-byte **`Length: 28`**, hex `00 1c`) + Server ACK **`1227`**.
  - **DNS Response (`0x7d0c`):** Gói **`1228`** (tiền tố 2-byte **`Length: 76`**, hex `00 4c`, `Flags: 0x8180`, 3 bản ghi A `TTL: 300`, `[Time: 70.814 ms]`) + Client ACK **`1229`**.
  - **Đóng kết nối (Client `172.20.10.2` đóng trước):** `FIN, ACK` (Client) = **`1231`** → `FIN, ACK` (Server) = **`1238`** → `ACK` (Client) = **`1241`**.

- **Thí nghiệm 3 — Bảng so sánh UDP vs. TCP (Bước 2 vs. Bước 3, truy vấn `A`):**

  | Tiêu chí | Bước 2 (UDP: gói `1044, 1046`) | Bước 3 (TCP: `tcp.stream eq 112`) |
  |---|---|---|
  | **Số gói tin** | **2 gói** | **10 gói** (`1208, 1215, 1217, 1218, 1227, 1228, 1229, 1231, 1238, 1241`) |
  | **Tổng byte trên dây (`frame.len`)** | **188 B** (`70 + 118`) | **784 B** (`74+74+66+96+66+144+66+66+66+66`) |
  | **Tổng byte Header (`IP + UDP/TCP`)** | **56 B** (`28 × 2`) | **536 B** (`60×2 + 52×8`) |
  | **Thời gian từ gói đầu → Answer** | **184.23 ms** (`1046 − 1044`) | **216.64 ms** (`1228 − 1208`) |

- **Thí nghiệm 4 & 5 — Root Server, Cắt cụt (`TC=1`), Fallback TCP & Referral (Bước 4–5, ảnh `4.1` → `4.4`):**
  - **Bước 4 (`8.8.8.8`):** `NS <Root>` (`.` mã hóa 1 byte `00`): gói **`1407` / `1408`** (13 Root Servers); `A a.root-servers.net`: gói **`1596` / `1597`** → **`198.41.0.4`** (`TTL: 259192`).
  - **Bước 5 (`198.41.0.4`, `tcp.stream eq 184`):**
    - UDP Query (`0x8ac1`): **`2667`** (`144.900619 s`, `UDP Length: 36 B`).
    - UDP Response bị cắt cụt: **`2668`** (`145.087054 s`, `UDP Length: 500 B` / DNS `492 B`, `Flags: 0x8300` → **`TC=1, AA=0, RD=1, RA=0`**, `AN=0, NS=8, AR=15`).
    - TCP Handshake (`53721 → 53`): **`2669`** (`SYN`, `145.090174 s`), **`2670`** (`SYN, ACK`, `145.328739 s`), **`2671`** (`ACK`, `145.329396 s`).
    - TCP Query (`0x12a9`): **`2672`** (`145.329528 s`, `Length: 28 B`).
    - TCP Response đầy đủ: **`2673`** (`145.600226 s`, **`Length: 520 B`** > 512 B, `Flags: 0x8100` → **`TC=0, AA=0, RD=1, RA=0`**, `AN=0, NS=8, AR=16`, giới thiệu vùng **`vn`** với 8 bản ghi `NS` + 16 bản ghi Glue `A`/`AAAA`).
    - Đóng kết nối: **`2674`** (ACK), **`2675`** (FIN, ACK), **`2676`** (FIN, ACK), **`2677`** (ACK).
    - **Tổng thời gian Fallback Bước 5:** `145.600226 − 144.900619 =` **`699.61 ms`** (tốn thêm **`482.97 ms`** so với Bước 3).

### 2.2 Console Log đầy đủ Phần 1 (dùng để dán trực tiếp vào báo cáo)

```text
Microsoft Windows [Version 10.0.26300.9974]
(c) Microsoft Corporation. All rights reserved.

C:\Windows\System32>wsl
huynhkiet@DESKTOP-BI8S4O5:/mnt/c/Windows/System32$ resolvectl flush-caches
huynhkiet@DESKTOP-BI8S4O5:/mnt/c/Windows/System32$ nslookup
> server 8.8.8.8
Default server: 8.8.8.8
Address: 8.8.8.8#53
> tuoitre.vn
Server:         8.8.8.8
Address:        8.8.8.8#53

Non-authoritative answer:
Name:   tuoitre.vn
Address: 14.225.10.24
Name:   tuoitre.vn
Address: 123.30.151.125
Name:   tuoitre.vn
Address: 14.225.199.147
> set vc
> tuoitre.vn
Server:         8.8.8.8
Address:        8.8.8.8#53

Non-authoritative answer:
Name:   tuoitre.vn
Address: 14.225.199.147
Name:   tuoitre.vn
Address: 123.30.151.125
Name:   tuoitre.vn
Address: 14.225.10.24
> set novc
> set type=ns
> .
Server:         8.8.8.8
Address:        8.8.8.8#53

Non-authoritative answer:
.       nameserver = e.root-servers.net.
.       nameserver = i.root-servers.net.
.       nameserver = g.root-servers.net.
.       nameserver = h.root-servers.net.
.       nameserver = k.root-servers.net.
.       nameserver = j.root-servers.net.
.       nameserver = l.root-servers.net.
.       nameserver = d.root-servers.net.
.       nameserver = m.root-servers.net.
.       nameserver = c.root-servers.net.
.       nameserver = b.root-servers.net.
.       nameserver = f.root-servers.net.
.       nameserver = a.root-servers.net.

Authoritative answers can be found from:
> set type=a
> a.root-servers.net
Server:         8.8.8.8
Address:        8.8.8.8#53

Non-authoritative answer:
Name:   a.root-servers.net
Address: 198.41.0.4
> server 198.41.0.4
Default server: 198.41.0.4
Address: 198.41.0.4#53
> tuoitre.vn
;; Truncated, retrying in TCP mode.
Server:         198.41.0.4
Address:        198.41.0.4#53

Non-authoritative answer:
*** Can't find tuoitre.vn: No answer
> set debug
> tuoitre.vn
ex;; communications error to 198.41.0.4#53: timed out
;; communications error to 198.41.0.4#53: timed out
;; Truncated, retrying in TCP mode.
Server:         198.41.0.4
Address:        198.41.0.4#53

------------
    QUESTIONS:
        tuoitre.vn, type = A, class = IN
    ANSWERS:
    AUTHORITY RECORDS:
    ->  vn
        nameserver = c.dns-servers.vn.
        ttl = 172800
    ->  vn
        nameserver = a.dns-servers.vn.
        ttl = 172800
    ->  vn
        nameserver = e.dns-servers.vn.
        ttl = 172800
    ->  vn
        nameserver = g.dns-servers.vn.
        ttl = 172800
    ->  vn
        nameserver = b.dns-servers.vn.
        ttl = 172800
    ->  vn
        nameserver = d.dns-servers.vn.
        ttl = 172800
    ->  vn
        nameserver = f.dns-servers.vn.
        ttl = 172800
    ->  vn
        nameserver = h.dns-servers.vn.
        ttl = 172800
    ADDITIONAL RECORDS:
    ->  c.dns-servers.vn
        internet address = 203.119.38.105
        ttl = 172800
    ->  c.dns-servers.vn
        has AAAA address 2001:dc8:c000:7::105
        ttl = 172800
    ->  a.dns-servers.vn
        internet address = 194.0.1.18
        ttl = 172800
    ->  a.dns-servers.vn
        has AAAA address 2001:678:4::12
        ttl = 172800
    ->  e.dns-servers.vn
        internet address = 203.119.60.105
        ttl = 172800
    ->  e.dns-servers.vn
        has AAAA address 2001:dc8:1000:2::105
        ttl = 172800
    ->  g.dns-servers.vn
        internet address = 204.61.216.115
        ttl = 172800
    ->  g.dns-servers.vn
        has AAAA address 2001:500:14:6115:ad::1
        ttl = 172800
    ->  b.dns-servers.vn
        internet address = 203.119.73.105
        ttl = 172800
    ->  b.dns-servers.vn
        has AAAA address 2001:dc8:1:2::105
        ttl = 172800
    ->  d.dns-servers.vn
        internet address = 203.119.44.105
        ttl = 172800
    ->  d.dns-servers.vn
        has AAAA address 2001:dc8:8000:2::105
        ttl = 172800
    ->  f.dns-servers.vn
        internet address = 203.119.68.105
        ttl = 172800
    ->  f.dns-servers.vn
        has AAAA address 2001:dc8:d000:2::105
        ttl = 172800
    ->  h.dns-servers.vn
        internet address = 202.47.142.105
        ttl = 172800
    ->  h.dns-servers.vn
        has AAAA address 2001:dc8:6000::105
        ttl = 172800
------------
Non-authoritative answer:
*** Can't find tuoitre.vn: No answer
> exit
```

---

## 3. Phần 2 — Dữ liệu đã kiểm chứng (`smtp-2026.pcapng`)

> **Không cần chụp lại ảnh Phần 2.** Toàn bộ 13 ảnh (`Ảnh 6.1` → `Ảnh 9.3`) đã duyệt đạt chuẩn 100%.

- **TN 6 (`Ảnh 6.1, 6.2, 6.3`):**
  - Giao thức: **TCP**. Client `10.35.3.213:51319` ↔ Server `171.64.13.18:25`.
  - Bắt tay 3 bước: Gói **`1`** (`SYN`, `MSS = 1460`), **`2`** (`SYN, ACK`, `MSS = 1363`), **`3`** (`ACK`).
  - Phản hồi `220`: Gói **`4`** (`S: 220 smtp-unencrypted.stanford.edu ESMTP Postfix`) → **Server nói trước**.
- **TN 7 (`Ảnh 7.1, 7.2, 7.3, 7.4`):**
  - Client ACK gói `220` lần đầu ở Gói **`5`** (`Seq = 1`, `Ack = 50`), trong khi `Len(gói 4) = 49` → `Ack = 49 + 1 = 50` do cờ **`SYN`** ở gói `2` chiếm 1 số thứ tự ảo; `Seq = 1` ở gói `5` do Client đã gửi `SYN` ở gói `1`.
  - `HELO` (Gói **`6`**): `Seq = 1`, `Len = 30` → `Next Seq = 31` (khớp `Ack = 31` gói `7` và `Seq = 31` gói `10`).
  - `250` (Gói **`8`**): `Seq = 50`, `Len = 35` → `Next Seq = 85` (khớp `Ack = 85` gói `9` và `Seq = 85` gói `12`).
- **TN 8 (`Ảnh 8.1, 8.2, 8.3`):**
  - Bộ lọc `tcp.len > 0` hiển thị **`19` gói** (`4, 6, 8, 10, 12, 14, 15, 18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 38, 40`).
  - Envelope (`MAIL FROM: ms.frizzle@MagicSchoolBus.com`, `RCPT TO: emarx1@stanford.edu`) khớp Message Header (`From:`, `To:`).
  - Dấu kết thúc `<CR><LF>.<CR><LF>` và gói tái lắp ráp **IMF**: Gói **`34`**.
  - Bảo mật: SMTP bản rõ đọc trọn nội dung (`Subject: Field trip`, body: `Today we're going inside a TCP packet. Seat belts, everyone!`); `STARTTLS` (cổng `25`/`587`), Authenticated Mail Submission (cổng `587` STARTTLS / `465` SMTPS).
- **TN 9 (`Ảnh 9.1, 9.2, 9.3`):**
  - Gói **`15`**: `[TCP Retransmission]` trùng Gói **`14`** (cùng `Seq=73, Ack=99, Len=30`; `TSval(14) = 997623249`, `TSval(15) = 997623294`).
  - Gói **`17`**: `[TCP Dup ACK 16#1]` trùng Gói **`16`** (cùng `Seq=99, Ack=103, Len=0`; `TSecr(16) = 997623249`, `TSecr(17) = 997623294`).
  - **Gói 14 KHÔNG bị mất:** `TSecr(16) == TSval(14)` chứng minh server đã nhận gói 14; ACK về chậm hơn RTO (~45 ms) nên client truyền lại gói 15, server nhận dữ liệu trùng nên phát Dup ACK 17 có `TSecr(17) == TSval(15)`.
  - **Đóng kết nối:** **Server** gửi `FIN` trước sau `221 2.0.0 Bye` (gói `40`) — 4 gói: **`42`** (S→C `FIN, ACK`), **`43`** (C→S `ACK`), **`44`** (C→S `FIN, ACK`), **`45`** (S→C `ACK`).

---

## 4. Phần 3 — Dữ liệu đã kiểm chứng (`Package/traceroute.pcapng`, TN 10–13)

> File `Package/traceroute.pcapng` đã được bắt lại chuẩn xác (đủ 272 gói tin, định dạng `pcapng`, có đủ Hop 1 `172.28.208.1`, probe cổng `53` ở Bước 1, hiện tượng Multipath ở Hop 5, và `ICMP Echo Reply` từ `8.8.8.8` ở Bước 2).

### 4.1 Thông tin Hệ điều hành & Câu lệnh đã chạy

- **Hệ điều hành:** **Windows 11 (NT 10.0.26300.0)** chạy **WSL 2 (Ubuntu)** *(gợi ý chạy nhanh `lsb_release -d` hoặc `cat /etc/os-release` trong WSL nếu muốn ghi rõ số phiên bản Ubuntu trong báo cáo)*.
- **Bước 1 (UDP Probes):** `traceroute -n -p 53 8.8.8.8`
- **Bước 2 (ICMP Echo Probes):** `sudo traceroute -I -n 8.8.8.8`
- *(Lưu ý dùng cờ `-n` để bỏ phân giải DNS ngược PTR giúp file bắt gói sạch theo đúng khuyến nghị của đề bài.)*

### 4.2 Bản đồ gói tin & Số liệu chính xác (TN 10–13)

- **Thí nghiệm 10 — Phân tích Gói thăm dò UDP (Bước 1):**
  - **Giao thức tầng giao vận:** **UDP**. **IP máy nguồn:** **`172.28.221.168`**.
  - **Bảng 6 gói thăm dò UDP đầu tiên:**

    | Gói (`No.`) | Thời gian (`t`, s) | IP TTL | Source Port | Destination Port | UDP Length | UDP Payload | Frame Length |
    |---|---|---|---|---|---|---|---|
    | **`27`** | `50.627238` | `1` | `37344` | **`53`** | `40 B` | `32 B` | `74 B` |
    | **`28`** | `50.627248` | `1` | `44499` | **`54`** | `40 B` | `32 B` | `74 B` |
    | **`29`** | `50.627256` | `1` | `53810` | **`55`** | `40 B` | `32 B` | `74 B` |
    | **`30`** | `50.627261` | `2` | `44032` | **`56`** | `40 B` | `32 B` | `74 B` |
    | **`31`** | `50.627267` | `2` | `42762` | **`57`** | `40 B` | `32 B` | `74 B` |
    | **`32`** | `50.627273` | `2` | `45350` | **`58`** | `40 B` | `32 B` | `74 B` |

  - **Quy luật cổng & đối chiếu `man traceroute`:**
    - `Source Port` thay đổi ngẫu nhiên (ephemeral port riêng cho mỗi probe).
    - `Destination Port` bắt đầu từ `53` và tăng dần `+1` sau mỗi gói (`53, 54, 55, ..., 142`) — **khớp hoàn toàn** với mô tả `-p port` trong `man traceroute`: *"For UDP tracing, specifies the destination port base traceroute will use (the destination port number will be incremented by each probe)."*
  - **Số lượng probe & cơ chế gửi song song (`-N 16`):**
    - Mỗi mức TTL gửi **`3` gói** thăm dò.
    - Trước khi gói phản hồi đầu tiên (**`No.43`** lúc `50.627568 s`) quay về, máy nguồn đã gửi đi **`16` gói thăm dò** (`No.27` → `No.42`).
    - TTL của gói probe cuối cùng gửi trước phản hồi đầu tiên (**`No.42`** lúc `50.627365 s`): **`TTL = 6`** (`Dst Port = 68`).
  - **Giải mã nhầm thành DNS (lọc `dns`):**
    - Có! Gói **`No.27`** (`172.28.221.168:37344 → 8.8.8.8:53`) bị Wireshark tự động giải mã nhầm là `DNS` (báo `[Malformed Packet: DNS]` / dữ liệu rác) vì dissector Wireshark mặc định gán mọi lưu lượng UDP cổng `53` là DNS. *(Lưu ý: gói **`No.44`** — ICMP Time Exceeded từ Hop 1 — nhúng lại toàn bộ `60 byte` của gói `27` nên cũng có thể xuất hiện khi lọc `dns`.)*
    - **Không phải DNS thật:** Payload `32 byte` của `No.27` thực chất là chuỗi ký tự đệm tăng dần `40 41 42 ... 5f` (`@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`), không có cấu trúc DNS Header.

- **Thí nghiệm 11 — Gói phản hồi ICMP Time Exceeded:**
  - **Hop 1 (`172.28.208.1` — cổng ảo WSL 2):** Gói **`43, 44, 45`**, `ICMP Type = 11` (*Time-to-live exceeded*), `Code = 0` (*Time to live exceeded in transit*); nhúng toàn bộ `60 byte` gói IP gốc (`20B IP + 8B UDP + 32B payload`).
  - **Hop 3 (`118.69.185.190`):** Gói **`63, 64, 65`**, `ICMP Type = 11`, `Code = 0`; nhúng đúng `28 byte` tối thiểu theo RFC 792 (`20B IP Header + 8B UDP Header` gồm `Src Port, Dst Port, Length, Checksum`). *(Lưu ý: IP TTL trong header gốc được sao chép là `1` vì router giảm TTL về `0` hoặc đọc giá trị tại thời điểm hết hạn — trong file bắt gói trường `inner_ttl` ghi `1`.)*
  - **Khớp probe–reply & đối chiếu RTT:**
    - Hop 1: Probe **`No.27`** (`50.627238 s`, `37344 → 53`) ↔ Reply **`No.44`** (`50.627568 s`) → **`RTT = 0.330 ms`** (console Hop 1: `0.341 ms`).
    - Hop 3: Probe **`No.33`** (`50.627278 s`, `60717 → 59`) ↔ Reply **`No.63`** (`50.637262 s`) → **`RTT = 9.984 ms`** (console Hop 3: `9.985 ms`).
  - **Hop `* * *` (chọn Hop 7, `ip.ttl == 7`):**
    - Các gói probe của Hop 7: Bước 1 là **`No.48, 50, 52`** (`dport = 71, 72, 73`); Bước 2 là **`No.164, 166, 168`** (`seq = 19, 20, 21`).
    - Kiểm tra `icmp.type == 3`: **`0` gói** trong toàn bộ file.
    - Kiểm tra `icmp.type == 11`: **không có** bất kỳ gói nào khớp `dport 71..73` hay `seq 19..21` → hoàn toàn không có phản hồi quay về (router/firewall tại chặng 7 chặn/không sinh `ICMP Time Exceeded` hoặc đánh rơi gói).
  - **Multipath / Load Balancing (Hop 5 ở Bước 1):**
    - Console Hop 5: `5  42.112.0.76  9.454 ms  9.665 ms 42.112.0.78  9.912 ms` (xuất hiện **2 IP khác nhau** trên cùng một dòng!).
    - Khớp từng gói ở `TTL = 5`:
      - **`No.39`** (`34069 → 65`) → **`No.55`** từ **`42.112.0.76`** (`RTT = 9.452 ms`, console `9.454 ms`).
      - **`No.40`** (`42825 → 66`) → **`No.57`** từ **`42.112.0.76`** (`RTT = 9.665 ms`, console `9.665 ms`).
      - **`No.41`** (`48821 → 67`) → **`No.67`** từ **`42.112.0.78`** (`RTT = 9.911 ms`, console `9.912 ms`).
    - Nguyên nhân: Các router lõi dùng cân bằng tải đa đường (ECMP) băm theo 5-tuple (`IP nguồn/đích, giao thức, cổng nguồn/đích`). Vì 3 gói UDP của `traceroute` đổi cả cổng nguồn và cổng đích (`65, 66, 67`), thuật toán băm đẩy probe `41` qua nhánh `42.112.0.78` còn `39, 40` qua `42.112.0.76`.

- **Thí nghiệm 12 — Gói thăm dò ICMP Echo (Bước 2):**
  - **ICMP Type & Code của probe (`No.143..215`):** `Type = 8` (*Echo (ping) request*), `Code = 0`, payload `32 byte` (IP `60 B`, Frame `74 B`).
  - **Thay đổi các trường:** `TTL` giữ nguyên mỗi 3 gói rồi tăng `+1` (`1 → 16`); `Identifier` cố định **`0x2b75`** (`11125`); `Sequence Number` tăng **`+1`** sau mỗi gói (`1 → 46`).
  - **Kết thúc dò đường:** `8.8.8.8` trả về **`ICMP Echo Reply` (`Type = 0, Code = 0`)** tại **`TTL = 13`**: Probe **`No.197`** (`seq=37`, `90.534588 s`) ↔ Reply **`No.216`** (`90.564434 s`, `RTT = 29.846 ms`, console `29.850 ms`), cùng `No.199 → 217` và `No.201 → 218`. Tổng số hop tới `8.8.8.8` là **`13` hops**. *(Do gửi song song `-N 16`, trước khi `No.216` về tới nơi, `traceroute` đã kịp gửi thêm 7 probe ở `TTL = 14, 15, 16`, tổng `46` probe và nhận thêm `7` Echo Reply `No.219..225`.)*
  - **So sánh với `tracert` Windows:** `tracert 8.8.8.8` tương ứng với **Bước 2** (`sudo traceroute -I 8.8.8.8`) vì đều dùng `ICMP Echo Request`; không thể dùng `tracert` cho Bước 1 vì `tracert` không hỗ trợ gửi UDP và không có cờ `-p`.

- **Thí nghiệm 13 — Bảng so sánh UDP vs. ICMP & Giải thích:**

  | Tiêu chí so sánh | Bước 1 (`traceroute -n -p 53 8.8.8.8`) | Bước 2 (`sudo traceroute -I -n 8.8.8.8`) |
  |---|---|---|
  | **Số hop hiển thị trên console** | **`30` hops** | **`13` hops** |
  | **Hop cuối cùng có phản hồi** | **Hop 9** (`142.250.161.70`) | **Hop 13** (`8.8.8.8`) |
  | **Số dòng `*`** | **`22` dòng toàn `* * *`** (Hop 7, Hops 10–30) + `3` dòng `*` một phần (Hops 6, 8, 9) | **`2` dòng toàn `* * *`** (Hops 7, 8) + `2` dòng `*` một phần (Hops 4, 6) |
  | **Tổng số gói thăm dò đã gửi (Wireshark)** | **`90` gói** (`ip.dst == 8.8.8.8 && udp && !icmp`) *(lưu ý: nếu chỉ lọc `ip.dst == 8.8.8.8 && udp` sẽ ra `108` gói do cộng thêm `18` gói ICMP Time Exceeded ở Bước 1 nhúng bản sao IP/UDP gốc bên trong)* | **`46` gói** (`ip.dst == 8.8.8.8 && icmp && !(icmp.type == 11)`) *(39 gói cho 13 hop + 7 gói `TTL=14..16` gửi song song; nếu chỉ lọc `ip.dst == 8.8.8.8 && icmp` sẽ ra `91` do cộng thêm `18 + 27 = 45` gói ICMP Time Exceeded)* |
  | **Cách kết thúc quá trình dò đường** | Tự dừng khi chạm giới hạn tối đa **`30` hops** (không nhận được phản hồi đích) | Kết thúc khi nhận **`ICMP Echo Reply (Type 0, Code 0)`** từ `8.8.8.8` ở `TTL = 13` |

  - **Tại sao Bước 1 không nhận được phản hồi kết thúc từ `8.8.8.8`?** Ở chặng 13 (tới `8.8.8.8`), các gói thăm dò `TTL = 13` (**`No.81, 82, 83`**) có cổng đích tăng lên **`89, 90, 91`** (còn gói duy nhất mang cổng `53` là **`No.27`** có `TTL = 1` nên đã chết ngay tại Hop 1 `172.28.208.1`). Tường lửa biên của Google chặn/lờ đi (silent drop) các gói UDP cổng lạ và không trả về `ICMP Port Unreachable (Type 3, Code 3)` → trace UDP in `* * *` đến hết hop 30 rồi dừng.

### 4.3 Console Log đầy đủ Phần 3 (dán trực tiếp vào báo cáo)

```text
khangpham@LAPTOP-TMODVFQR:~$ traceroute -n -p 53 8.8.8.8
traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 60 byte packets
 1  172.28.208.1  0.341 ms  0.322 ms  0.313 ms
 2  172.16.0.1  4.174 ms  3.943 ms  3.680 ms
 3  118.69.185.190  9.985 ms  9.980 ms  9.975 ms
 4  42.112.3.139  9.930 ms  9.925 ms  9.895 ms
 5  42.112.0.76  9.454 ms  9.665 ms 42.112.0.78  9.912 ms
 6  * 42.112.0.79  9.601 ms *
 7  * * *
 8  * * 118.69.249.46  35.774 ms
 9  * 142.250.161.70  33.766 ms *
10  * * *
11  * * *
12  * * *
13  * * *
14  * * *
15  * * *
16  * * *
17  * * *
18  * * *
19  * * *
20  * * *
21  * * *
22  * * *
23  * * *
24  * * *
25  * * *
26  * * *
27  * * *
28  * * *
29  * * *
30  * * *
khangpham@LAPTOP-TMODVFQR:~$ sudo traceroute -I -n 8.8.8.8
[sudo: authenticate] Password:
traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 60 byte packets
 1  172.28.208.1  0.271 ms  0.247 ms  0.245 ms
 2  172.16.0.1  2.909 ms  3.115 ms  3.326 ms
 3  118.69.185.190  5.657 ms  5.884 ms  7.490 ms
 4  42.112.0.5  8.905 ms  8.904 ms *
 5  42.112.0.76  7.486 ms  7.485 ms  7.484 ms
 6  42.112.0.77  8.901 ms * *
 7  * * *
 8  * * *
 9  118.69.249.46  31.684 ms  33.702 ms  33.958 ms
10  142.250.160.180  34.127 ms  33.131 ms  34.844 ms
11  209.85.243.161  34.828 ms  30.714 ms  31.473 ms
12  142.251.230.73  30.574 ms  28.859 ms  28.053 ms
13  8.8.8.8  29.850 ms  29.838 ms  29.659 ms
khangpham@LAPTOP-TMODVFQR:~$ man traceroute | grep -A 8 -E "^\s*-p "
       -p port, --port=port
              For  UDP  tracing, specifies the destination port base traceroute will use (the destination
              port number will be incremented by each probe).
              For ICMP tracing, specifies the initial ICMP sequence  value  (incremented  by  each  probe
              too).
              For  TCP  and  others specifies just the (constant) destination port to connect. When using
              the tcptraceroute wrapper, -p specifies the source port.

       -t tos, --tos=tos
```

### 4.4 Bộ 11 ảnh bằng chứng Phần 3 đã chụp & khoanh đỏ (đã duyệt 11/11)

| Tên ảnh gợi ý | Bộ lọc Wireshark | Gói tin chọn & Nội dung cần khoanh đỏ |
|---|---|---|
| `Ảnh 10.1.png` | `ip.dst == 8.8.8.8 && udp && !icmp` | Khoanh 6 gói đầu **`27` → `32`** (`TTL=1,1,1,2,2,2`; `Dst Port=53..58`), thanh trạng thái **`Displayed: 90`**, và chi tiết gói `27` (`Time to Live: 1`, `Src/Dst Port`, `Length: 40`, `32 bytes` payload) |
| `Ảnh 10.2.png` | `(ip.dst == 8.8.8.8 && udp && !icmp) \|\| icmp.type == 11` | Khoanh cụm **16 gói probe `27` → `42`**, gói **`42`** (`TTL = 6`), và gói phản hồi đầu tiên **`43`** ngay bên dưới |
| `Ảnh 10.3.png` | `dns` | Khoanh gói **`27`** (bị giải mã nhầm thành `DNS` / `Malformed Packet`) và chuỗi byte payload giả `40 41 42 ...` (`@ABC...`) *(lưu ý: `No.44` cũng có thể hiện do nhúng bản sao gói `27`)* |
| `Ảnh 11.1.png` | `frame.number == 44 \|\| frame.number == 63` | Khoanh `Source` (`172.28.208.1` & `118.69.185.190`), `Type: 11`, `Code: 0`, và phần header IP/UDP gốc nhúng bên trong gói ICMP |
| `Ảnh 11.2.png` | `frame.number == 33 \|\| frame.number == 63` | Khoanh `Time` của probe **`33`** (`50.627278`) và reply **`63`** (`50.637262`) cùng cặp cổng `60717 → 59` khớp nhau |
| `Ảnh 11.3a.png` | `ip.ttl == 7` | Khoanh 3 gói probe UDP Hop 7 (`No.48, 50, 52`, `dport = 71, 72, 73`) và 3 gói ICMP Hop 7 (`No.164, 166, 168`) |
| `Ảnh 11.3b.png` | `icmp.type == 3` | **Ảnh bắt buộc:** Khoanh thanh lọc `icmp.type == 3` và thanh trạng thái `Displayed: 0` (chứng minh không có `Destination Unreachable` nào) |
| `Ảnh 11.4.png` | `frame.number == 39 \|\| frame.number == 40 \|\| frame.number == 41 \|\| frame.number == 55 \|\| frame.number == 57 \|\| frame.number == 67` | Khoanh 3 probe Hop 5 (`39, 40, 41`) và 2 IP trả lời khác nhau (`42.112.0.76` ở `55, 57` và `42.112.0.78` ở `67`) |
| `Ảnh 12.1.png` | `ip.dst == 8.8.8.8 && icmp && !(icmp.type == 11)` | Khoanh các gói đầu (`143..148`), thanh trạng thái **`Displayed: 46`**, và trong gói **`143`**: `Type: 8`, `Code: 0`, `Identifier: 0x2b75`, `Sequence Number: 1` |
| `Ảnh 12.2.png` | `icmp.type == 0 \|\| frame.number == 197` | Khoanh gói **`216`** (`8.8.8.8`, `Type: 0`, `Code: 0`, `Seq: 37`) và probe **`197`** (`TTL: 13`) |
| `Ảnh 13.1.png` *(tuỳ chọn)* | `ip.dst == 8.8.8.8 && udp && !icmp` | Khoanh thanh lọc và thanh trạng thái **`Displayed: 90`** (đối chiếu tổng số probe Bước 1 trong bảng TN 13) |

---

## 5. Quy cách xuất Báo cáo PDF & Nén ZIP nộp bài (10 điểm Report Quality)

Cấu trúc **duy nhất 1 tệp ZIP** (thay `StudentID1_StudentID2_StudentID3` bằng MSSV nhóm):

```text
StudentID1_StudentID2_StudentID3.zip
└── StudentID1_StudentID2_StudentID3/
    ├── Package/
    │   ├── dns_udp_tcp.pcapng          ← Phần 1 (đã xong, giữ nguyên)
    │   └── traceroute.pcapng           ← Phần 3 (file mới sau khi bắt lại)
    └── StudentID1_StudentID2_StudentID3.pdf
```

**Lưu ý tránh mất điểm:**
- Thư mục `Package/` **CHỈ chứa đúng 2 file** trên — **KHÔNG nộp lại `smtp-2026.pcapng`**, không để lẫn `HANDOFF.md` hay các file ảnh `.png` rời trong file ZIP nộp bài.
- Mọi ảnh trong báo cáo PDF đều phải có đánh dấu khoanh đỏ/tô sáng rõ ràng (bộ ảnh P1 & P2 hiện tại đã đạt chuẩn).
- Nhớ đưa đủ: Console log Phần 1 (kèm `set debug`), Console log Phần 3 (kèm HĐH & câu lệnh), bảng TN 3, bảng TN 8, bảng TN 10 (6 gói đầu), và bảng TN 13.
