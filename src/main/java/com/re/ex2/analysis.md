Vấn đề hiện tại

Sau khi triển khai JwtAuthenticationFilter và SecurityConfig, người dùng vẫn không thể truy cập các API được bảo vệ mặc dù đã gửi JWT hợp lệ. Hệ thống trả về lỗi 403 Forbidden hoặc không nhận diện được thông tin xác thực từ JWT.

Mã nguồn

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;
import com.example.project.jwt.JwtTokenProvider; // Giả sử có lớp này

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    @Autowired
    private JwtTokenProvider tokenProvider;

    @Autowired
    private UserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        try {
            String jwt = getJwtFromRequest(request);
            if (StringUtils.hasText(jwt) && tokenProvider.validateToken(jwt, null)) { // Lỗi logic ở đây
                String username = tokenProvider.getUsernameFromJWT(jwt);
                // Đoạn code này sẽ không bao giờ được gọi nếu tokenProvider.validateToken(jwt, null) fails
                UserDetails userDetails = userDetailsService.loadUserByUsername(username);
            }
        } catch (Exception ex) {
            logger.error("Could not set user authentication in security context", ex);
        }
        filterChain.doFilter(request, response);
    }

    private String getJwtFromRequest(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization");
        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ")) {
            return bearerToken.substring(7);
        }
        return null;
    }
}
Yêu cầu nộp bài

Phần 1 - Phân tích logic: Phân tích mã_nguồn_lỗi của JwtAuthenticationFilter và JwtTokenProvider
(tham chiếu tài liệu Lesson 3). Chỉ ra điểm không nhất quán trong cách chúng tương tác với nhau,
đặc biệt là với phương thức validateToken. Trong JwtAuthenticationFilter, phương thức 
tokenProvider.validateToken(jwt, null) được gọi. Tuy nhiên, theo JwtTokenProvider mẫu, 
phương thức validateToken yêu cầu một đối tượng UserDetails để so sánh username. Việc truyền 
null vào đây sẽ khiến phương thức validateToken (nếu được triển khai đúng như tài liệu gốc) 
không thể thực hiện kiểm tra username.equals(userDetails.getUsername()) và có thể trả về false 
hoặc ném ngoại lệ, ngăn cản việc thiết lập Authentication vào SecurityContextHolder. Do đó, 
người dùng không được xác thực đúng cách.


---
Sai thứ tự logic (Vòng lặp vô hạn về mặt logic): Trong mã nguồn lỗi gọi tokenProvider.validateToken(jwt, null) 
trước khi lấy username và nạp UserDetails. Nếu JwtTokenProvider yêu cầu UserDetails để kiểm 
tra tính hợp lệ (như so sánh username, check hết hạn), việc truyền null chắc chắn sẽ làm hàm 
này trả về false hoặc gây ra NullPointerException.

Thiếu thiết lập Ngữ cảnh Bảo mật (SecurityContext):
Ngay cả khi lấy được UserDetails, mã nguồn hiện tại chỉ gán vào biến cục bộ chứ chưa hề tạo đối 
tượng UsernamePasswordAuthenticationToken và lưu vào SecurityContextHolder. Do 
SecurityContextHolder trống, Spring Security sẽ coi đây là yêu cầu chưa xác thực và chặn lại 
bằng lỗi 403.




