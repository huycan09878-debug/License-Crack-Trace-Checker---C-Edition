License & Crack-Trace Checker (C++ Edition)
Giới thiệu
License & Crack-Trace Checker là một công cụ phân tích hệ thống được viết bằng C++ nhằm kiểm tra trạng thái bản quyền của Windows/Office và phát hiện các dấu vết của các công cụ bẻ khóa (crack/activator) phổ biến. Công cụ thực hiện các bước quét chuyên sâu từ Registry, dịch vụ hệ thống, cho đến việc phân tích tính toàn vẹn của bộ nhớ trong RAM (In-memory tampering).
 Dự án bao gồm khả năng dọn dẹp an toàn có hỗ trợ sao lưu dữ liệu, tuy nhiên không có cơ chế tự bảo vệ (anti-kill).
 Tính năng chính
Công cụ thực hiện kiểm tra qua nhiều giai đoạn:
Giai đoạn 1: Thông tin Hệ điều hành & Quyền Quản trị
Xác minh công cụ đang được chạy dưới quyền Administrator.
 Lấy thông tin phiên bản Windows (tự động nhận diện Windows 11 dựa trên số Build) và kiến trúc hệ thống (32-bit/64-bit).
 Giai đoạn 2: Giải mã Product Key
Giải mã khóa sản phẩm (Product Key) từ DigitalProductId trong Registry.
 Truy xuất khóa bản quyền OEM được nhúng trong BIOS (OA3xOriginalProductKey) thông qua WMI.
 Giai đoạn 3 & 4: Quét dấu vết Crack chuyên sâu
KMS & Office: Quét Registry để tìm máy chủ KMS giả mạo đối với cả Windows và Office (bao gồm cả giá trị khóa NoGenTicket).
 Mạng & Tường lửa: Kiểm tra tiến trình đang lắng nghe ở cổng 1688 (KMS) và các quy tắc chặn máy chủ Microsoft trong Outbound Firewall.
 Hệ thống & Tệp tin: Kiểm tra IFEO hijack, sự hiện diện của Ticket giả mạo trong thư mục Temp, và dấu vết file cài đặt crack (Breadcrumbs) tại Downloads, Desktop, Temp.
 Tính toàn vẹn (Integrity): Đánh giá dung lượng và thời gian sửa đổi của tokens.dat và data.dat so với ngày cài đặt hệ điều hành. Kiểm tra chữ ký số Authenticode của các tệp tin bản quyền quan trọng (sppsvc.exe, slui.exe, v.v.) và lỗ hổng Ohook trên sppc.dll.
 WMI & Tác vụ ngầm: Quét sự can thiệp của WMI Persistence, trạng thái chứng nhận Software Licensing (SLC), các Dịch vụ ẩn (Hidden Services) làm giả lập KMS, và phân tích hành vi nguy hiểm của Task Scheduler.
 Phân tích Bộ nhớ (Memory Scan):
Phát hiện vùng nhớ RWX không được ánh xạ (file-backed) nhằm tìm shellcode.
 So sánh mã băm SHA-256 của phân vùng .text trong RAM so với tệp tin trên ổ cứng.
 Phát hiện các mô-đun PE lạ không được Windows Loader quản lý và Inline API Hooking trên các hàm xác thực chữ ký số.
 Phân tích Tệp tin: So khớp mã băm SHA-256 của các tệp tin .bat/.cmd/.ps1 nghi ngờ với danh sách đen (Blacklist) các công cụ lậu đã biết.
 Hướng dẫn biên dịch (Dành cho Lập trình viên)
Nếu bạn sử dụng MinGW (MSYS2, TDM-GCC, WinLibs), vui lòng lưu ý các cấu hình bắt buộc sau để tránh xung đột thư viện:
Phải #include <winsock2.h> TRƯỚC <windows.h>.
 Bắt buộc định nghĩa macro WIN32_LEAN_AND_MEAN để ngăn windows.h tự động gọi winsock.h cũ.
 Bắt buộc định nghĩa UNICODE và _UNICODE trước khi gọi windows.h để đảm bảo các macro hệ thống trỏ đúng về phiên bản wide-char (LPCWSTR).
 Các thư viện liên kết (Linker Flags) cần thiết:
taskschd.lib, psapi.lib, bcrypt.lib, netapi32.lib, comctl32.lib, advapi32.lib, shlwapi.lib, wbemuuid.lib, ole32.lib, oleaut32.lib, iphlpapi.lib, wintrust.lib, wevtapi.lib, ws2_32.lib.
 ⚠️ CẢNH BÁO QUAN TRỌNG DÀNH CHO NGƯỜI DÙNG
Để đảm bảo an toàn và tính chính xác, bạn vui lòng đọc kỹ các cảnh báo dưới đây trước khi sử dụng công cụ:
Yêu Cầu Quyền Quản Trị (Administrator): Công cụ phải được chạy dưới quyền Admin để có thể truy cập và quét các vùng nhớ hệ thống, registry và dịch vụ ngầm. Nếu không, kết quả quét sẽ bị thiếu sót.
 Khả Năng Nhận Diện Nhầm (False Positives):
Công cụ có thể đánh dấu cấu hình máy chủ KMS là nghi ngờ nếu bạn đang sử dụng KMS thật trong môi trường mạng nội bộ của doanh nghiệp (Domain).
 Các cảnh báo liên quan đến việc vô hiệu hóa Windows Update, Telemetry, hoặc RegistryTools (chính sách hệ thống) có thể xuất hiện nếu máy tính của bạn bị bộ phận IT trong công ty khóa lại vì lý do bảo mật, chứ không hẳn là do công cụ crack.
 Tường lửa chặn máy chủ Microsoft có thể là do bạn hoặc một phần mềm diệt virus/bảo mật khác chủ động thiết lập.
 Cơ Chế Quét Bộ Nhớ (Memory Scan): Phần mềm sẽ mở và đọc bộ nhớ của các tiến trình hệ thống như sppsvc.exe, osppsvc.exe và winword.exe. Điều này là bình thường trong quá trình phân tích tính toàn vẹn, nhưng có thể khiến một số phần mềm Anti-Virus bên thứ 3 nghi ngờ.
 Không Có Tính Năng Tự Bảo Vệ: Công cụ này hiện chưa được trang bị cơ chế tự bảo vệ hay chống bị tắt ép buộc (anti-kill). Nếu hệ thống của bạn đang bị kiểm soát bởi một mã độc hoặc công cụ crack tinh vi, chúng có thể chủ động tắt ứng dụng này trước khi nó kịp quét xong.
 Về extra_hashes.txt: trên máy bạn tải về rồi đặt vào thư mục C:\ProgramData\LicenseChecker\extra_hashes.txt 
IsSensitiveSystemProcess() — loại trừ ~30 tiến trình (hệ thống lõi + nhiều AV phổ biến)
SafeReadProcessMemory() — check PAGE_NOACCESS/PAGE_GUARD qua VirtualQueryEx trước khi đọc, rẽ nhánh SEH cho MSVC
Áp dụng vào cả 5 chỗ gọi ReadProcessMemory trong file, cả 3 vòng lặp theo tiến trình
