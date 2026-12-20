
package com.securebank.service.impl;

import com.securebank.dto.RefreshTokenResponse;
import com.securebank.entity.RefreshToken;
import com.securebank.entity.User;
import com.securebank.repository.RefreshTokenRepository;
import com.securebank.security.CustomUserDetails;
import com.securebank.security.JwtService;
import com.securebank.service.RefreshTokenService;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

@Service
public class RefreshTokenServiceImpl implements RefreshTokenService {

    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtService jwtService;
    private final SecureRandom secureRandom = new SecureRandom();

    @Value("${app.jwt.refresh-token-expiration}")
    private long refreshTokenExpiration;

    @Value("${app.jwt.access-token-expiration}")
    private long accessTokenExpiration;

    public RefreshTokenServiceImpl(
            RefreshTokenRepository refreshTokenRepository,
            JwtService jwtService) {

        this.refreshTokenRepository = refreshTokenRepository;
        this.jwtService = jwtService;
    }

    // Create a new refresh token and persist only its hash.
    @Override
    @Transactional
    public String createRefreshToken(User user) {

        String rawToken = generateSecureToken();

        RefreshToken refreshToken = new RefreshToken();

        refreshToken.setTokenHash(hashToken(rawToken));
        refreshToken.setUser(user);
        refreshToken.setExpiryDate(
                Instant.now().plusMillis(refreshTokenExpiration)
        );
        refreshToken.setRevoked(false);

        refreshTokenRepository.save(refreshToken);

        return rawToken;
    }

    // Validate and rotate an existing refresh token.
    @Override
    @Transactional
    public Optional<RefreshTokenResponse> rotateRefreshToken(
            String rawRefreshToken) {

        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            return Optional.empty();
        }

        String tokenHash = hashToken(rawRefreshToken);

        Optional<RefreshToken> optionalToken =
                refreshTokenRepository.findByTokenHashForUpdate(tokenHash);

        if (optionalToken.isEmpty()) {
            return Optional.empty();
        }

        RefreshToken oldToken = optionalToken.get();

        User user = oldToken.getUser();

        // Detect reuse of a previously revoked token.
        if (oldToken.isRevoked()) {
            revokeAllTokensForUser(user.getId());
            return Optional.empty();
        }

        // Reject expired tokens.
        if (!oldToken.getExpiryDate().isAfter(Instant.now())) {
            oldToken.setRevoked(true);
            return Optional.empty();
        }

        // Reject disabled or locked users.
        CustomUserDetails userDetails =
                new CustomUserDetails(user);

        if (!userDetails.isEnabled()
                || !userDetails.isAccountNonLocked()) {

            revokeAllTokensForUser(user.getId());
            return Optional.empty();
        }

        // Revoke the old token.
        oldToken.setRevoked(true);

        // Create replacement token.
        String newRefreshToken = generateSecureToken();

        RefreshToken replacement = new RefreshToken();

        replacement.setTokenHash(hashToken(newRefreshToken));
        replacement.setUser(user);
        replacement.setExpiryDate(
                Instant.now().plusMillis(refreshTokenExpiration)
        );
        replacement.setRevoked(false);

        refreshTokenRepository.save(replacement);

        // Generate replacement access token.
        String newAccessToken =
                jwtService.generateToken(userDetails);

        return Optional.of(
                new RefreshTokenResponse(
                        newAccessToken,
                        newRefreshToken,
                        "Bearer",
                        accessTokenExpiration / 1000
                )
        );
    }

    // Revoke one refresh-token session.
    @Override
    @Transactional
    public void revokeRefreshToken(String rawRefreshToken) {

        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            return;
        }

        String tokenHash = hashToken(rawRefreshToken);

        refreshTokenRepository.findByTokenHashForUpdate(tokenHash)
                .ifPresent(token -> token.setRevoked(true));
    }

    // Revoke all refresh-token sessions for a user.
    @Override
    @Transactional
    public void revokeAllUserTokens(Long userId) {

        revokeAllTokensForUser(userId);
    }

    private void revokeAllTokensForUser(Long userId) {

        List<RefreshToken> tokens =
                refreshTokenRepository.findAllByUserId(userId);

        tokens.forEach(token -> token.setRevoked(true));
    }

    // Generate a cryptographically secure random token.
    private String generateSecureToken() {

        byte[] randomBytes = new byte[64];

        secureRandom.nextBytes(randomBytes);

        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);
    }

    // Convert raw token into a SHA-256 hexadecimal hash.
    private String hashToken(String token) {

        try {
            MessageDigest digest =
                    MessageDigest.getInstance("SHA-256");

            byte[] hash = digest.digest(
                    token.getBytes(StandardCharsets.UTF_8)
            );

            return HexFormat.of().formatHex(hash);

        } catch (NoSuchAlgorithmException exception) {

            throw new IllegalStateException(
                    "SHA-256 algorithm is unavailable",
                    exception
            );
        }
    }
}
