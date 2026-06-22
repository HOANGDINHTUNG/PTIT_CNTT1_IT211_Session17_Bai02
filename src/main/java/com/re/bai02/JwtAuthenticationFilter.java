package com.re.bai02;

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

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    @Autowired
    private JwtTokenProvider tokenProvider;

    @Autowired
    private UserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        try {
            // Bước 1: Lấy JWT từ header Authorization
            String jwt = getJwtFromRequest(request);

            // Bước 2: Kiểm tra token có tồn tại và SecurityContext chưa có Authentication
            if (StringUtils.hasText(jwt)
                    && SecurityContextHolder.getContext().getAuthentication() == null) {

                // Bước 3: Lấy username từ JWT
                String username = tokenProvider.getUsernameFromJWT(jwt);

                // Bước 4: Load thông tin người dùng từ database hoặc service
                UserDetails userDetails = userDetailsService.loadUserByUsername(username);

                // Bước 5: Xác thực JWT bằng token và UserDetails
                if (tokenProvider.validateToken(jwt, userDetails)) {

                    // Bước 6: Tạo đối tượng Authentication cho Spring Security
                    UsernamePasswordAuthenticationToken authentication =
                            new UsernamePasswordAuthenticationToken(
                                    userDetails,
                                    null,
                                    userDetails.getAuthorities()
                            );

                    // Bước 7: Gắn thêm thông tin request hiện tại vào Authentication
                    authentication.setDetails(
                            new WebAuthenticationDetailsSource().buildDetails(request)
                    );

                    // Bước 8: Đưa Authentication vào SecurityContextHolder
                    SecurityContextHolder.getContext().setAuthentication(authentication);
                }
            }

        } catch (Exception ex) {
            logger.error("Could not set user authentication in security context", ex);

            // Nếu có lỗi xác thực, xóa context để tránh giữ trạng thái sai
            SecurityContextHolder.clearContext();
        }

        // Bước 9: Cho request đi tiếp trong filter chain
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