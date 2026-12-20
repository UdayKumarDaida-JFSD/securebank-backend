
package com.securebank.service;

import com.securebank.dto.RefreshTokenResponse;
import com.securebank.entity.User;

import java.util.Optional;

public interface RefreshTokenService {

    String createRefreshToken(User user);

    Optional<RefreshTokenResponse> rotateRefreshToken(
            String rawRefreshToken
    );

    void revokeRefreshToken(String rawRefreshToken);

    void revokeAllUserTokens(Long userId);
}
