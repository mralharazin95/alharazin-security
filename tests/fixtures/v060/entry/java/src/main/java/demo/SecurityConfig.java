package demo;

@Configuration
public class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a
            .requestMatchers("/api/docs/**").permitAll()
            .requestMatchers("/api/reports/**").authenticated()
            .anyRequest().permitAll());
        return http.build();
    }
}
