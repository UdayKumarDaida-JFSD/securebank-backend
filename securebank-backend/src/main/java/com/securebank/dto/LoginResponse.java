
package com.securebank.dto;

import java.util.Set;

public record LoginResponse(
        String accessToken,
        String refreshToken,
        String tokenType,
        long expiresIn,
        Long userId,
        String name,
        String email,
        Set<String> roles
) {
}
