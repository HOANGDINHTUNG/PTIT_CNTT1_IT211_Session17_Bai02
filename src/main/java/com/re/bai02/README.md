# Vận dụng cơ bản: Bảo mật API - Quản lý hàng tồn kho

## Phần 1 - Phân tích logic

### 1. Bối cảnh bài toán

Trong hệ thống quản lý hàng tồn kho, các API như:

- Thêm sản phẩm
- Cập nhật số lượng tồn kho
- Xóa sản phẩm
- Xem thông tin quản lý nội bộ

đều là các API cần được bảo vệ. Người dùng muốn truy cập các API này phải gửi JWT hợp lệ trong request, thường nằm trong header:

```http
Authorization: Bearer <jwt_token>