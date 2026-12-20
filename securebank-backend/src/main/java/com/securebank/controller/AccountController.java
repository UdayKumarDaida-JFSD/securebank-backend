package com.securebank.controller;

import com.securebank.security.CustomUserDetails;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    @GetMapping("/my-account")
    public Map<String, Object> getMyAccount(
            @AuthenticationPrincipal CustomUserDetails userDetails) {

        return Map.of(
                "message", "Authenticated successfully",
                "userId", userDetails.getId(),
                "name", userDetails.getName(),
                "email", userDetails.getUsername(),
                "roles", userDetails.getAuthorities()
                        .stream()
                        .map(authority -> authority.getAuthority())
                        .toList()
        );
    }
}