
package com.securebank.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;

@Service
public class JwtService {

    private final SecretKey signingKey;

    private final long accessTokenExpiration;

    private final String issuer = "securebank-backend";

    public JwtService(

            @Value("${app.jwt.secret}")
            String secret,

            @Value("${app.jwt.access-token-expiration}")
            long accessTokenExpiration) {

        byte[] keyBytes = Decoders.BASE64.decode(secret);

        this.signingKey =
                Keys.hmacShaKeyFor(keyBytes);

        this.accessTokenExpiration =
                accessTokenExpiration;
    }

    // Generate JWT Access Token
    public String generateToken(UserDetails userDetails) {

        Instant now = Instant.now();

        Instant expiration = now.plusMillis(
                accessTokenExpiration
        );

        List<String> roles = userDetails
                .getAuthorities()
                .stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        return Jwts.builder()

                // Subject
                .subject(userDetails.getUsername())

                // Custom claims
                .claim("roles", roles)

                // Token issuer
                .issuer(issuer)

                // Unique token ID
                .id(UUID.randomUUID().toString())

                // Issued time
                .issuedAt(Date.from(now))

                // Expiration time
                .expiration(Date.from(expiration))

                // Sign using HS256
                .signWith(signingKey, Jwts.SIG.HS256)

                // Generate compact JWT
                .compact();
    }

    // Extract username from JWT
    public String extractUsername(String token) {

        return extractAllClaims(token)
                .getSubject();
    }

    // Extract expiration date
    public Date extractExpiration(String token) {

        return extractAllClaims(token)
                .getExpiration();
    }

    // Check whether token has expired
    public boolean isTokenExpired(String token) {

        return extractExpiration(token)
                .before(new Date());
    }

    // Validate JWT against authenticated user
    public boolean isTokenValid(
            String token,
            UserDetails userDetails) {

        try {

            Claims claims = extractAllClaims(token);

            String username = claims.getSubject();

            Date expiration = claims.getExpiration();

            return username != null
                    && username.equals(
                    userDetails.getUsername()
            )
                    && expiration != null
                    && expiration.after(new Date())
                    && issuer.equals(claims.getIssuer());

        } catch (JwtException | IllegalArgumentException exception) {

            return false;
        }
    }

    // Parse and verify JWT signature
    private Claims extractAllClaims(String token) {

        return Jwts.parser()

                .verifyWith(signingKey)

                .build()

                .parseSignedClaims(token)

                .getPayload();
    }

}
