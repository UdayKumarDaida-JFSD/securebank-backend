
package com.securebank.config;

import com.securebank.entity.Role;
import com.securebank.entity.RoleName;
import com.securebank.repository.RoleRepository;

import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class DataInitializer {

    @Bean
    CommandLineRunner initializeRoles(
            RoleRepository roleRepository) {

        return args -> {

            for (RoleName roleName : RoleName.values()) {

                if (roleRepository.findByName(roleName)
                        .isEmpty()) {

                    roleRepository.save(
                            new Role(roleName)
                    );
                }
            }

            System.out.println(
                    "Default roles initialized successfully!"
            );
        };
    }
}
