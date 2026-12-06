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
| **Phần 3 — File bắt gói `traceroute.pcapng`** | ⚠️ **CẦN BẮT LẠI** | `Package/traceroute.pcapng` hiện bị thiếu Hop 1 & cổng 53 (xem Mục 4) |
| **Phần 3 — Ảnh bằng chứng (TN 10–13)** | ⬜ Chưa làm | Làm sau khi bắt lại `Package/traceroute.pcapng` |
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

## 4. Việc cần làm tiếp theo: Phần 3 (`Package/traceroute.pcapng`, TN 10–13)

### 4.1 Tại sao cần bắt lại `Package/traceroute.pcapng`?
File `Package/traceroute.pcapng` hiện có trong repo bị bắt trên card **`Wi-Fi` của Windows** trong khi chạy lệnh trong **WSL 2**, dẫn đến 3 gói đầu (`TTL = 1`, cổng `53, 54, 55`) bị cổng ảo WSL (`172.25.48.1`) hủy trước khi ra tới card Wi-Fi → **mất hoàn toàn gói cổng `53` (lọc `dns` ra 0 gói ở Câu 10.3)**, **mất phản hồi Hop 1 ở Câu 11.1**, và lệch TTL đi 1 đơn vị.

### 4.2 Cách bắt lại đạt chuẩn 10/10 (chọn 1 trong 2 cách)
- **Cách 1 (Wireshark trên Windows — nhanh nhất):**
  1. Chọn bắt gói trên card **`vEthernet (WSL ...)`** (không chọn `Wi-Fi`). *(Nếu dùng máy Linux/macOS thật thì bắt trực tiếp trên `Wi-Fi`/`en0` bình thường.)*
  2. Chạy lần lượt 2 lệnh trong WSL (Ubuntu) và **lưu toàn bộ console output + ghi rõ HĐH và câu lệnh**:
     ```bash
     traceroute -n -p 53 8.8.8.8
     sudo traceroute -I -n 8.8.8.8
     ```
  3. Kiểm tra nhanh trong Wireshark: gõ lọc `dns && ip.dst == 8.8.8.8` **phải thấy gói UDP tới cổng `53`** bị giải mã là DNS, và `icmp.type == 0` thấy Echo Reply từ `8.8.8.8`.
  4. Lưu đè thành **`Package/traceroute.pcapng`** (dùng *File → Save*).
- **Cách 2 (Dùng `tcpdump` trực tiếp trong WSL nếu Wireshark không hiện `vEthernet (WSL)`):**
  - Mở 2 tab Ubuntu: Tab 1 chạy `sudo tcpdump -i eth0 -w "<đường_dẫn>/Package/traceroute.pcapng"`, Tab 2 chạy 2 lệnh `traceroute` ở trên, xong qua Tab 1 bấm `Ctrl + C`. Sau đó mở bằng Wireshark và *File → Save As* dạng `.pcapng`.

### 4.3 Chụp ảnh & trả lời TN 10–13
- Sau khi có `Package/traceroute.pcapng` mới + console output mới, nhờ Antigravity kiểm tra file `traceroute.pcapng`, xuất số liệu TN 10–13 và danh sách ảnh cần chụp (đặc biệt **nhớ ảnh bằng chứng lọc `icmp.type == 3` cho dòng `* * *` ở TN 11**, kể cả khi danh sách trống 0 gói!).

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
