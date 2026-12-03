package fixture.main;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.Customizer;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
class Config {
 @Bean WebSecurityCustomizer exclusions(){return web -> web.ignoring().requestMatchers("/ignored/**");}
 @Bean @Order(-1) SecurityFilterChain api(HttpSecurity http) throws Exception {
  http.securityMatcher("/api/**").csrf(c -> c.disable());
  http.authorizeHttpRequests(a -> {
   a.requestMatchers(HttpMethod.GET,"/api/public").permitAll();
   a.requestMatchers("/api/admin").hasRole("ADMIN");
   a.requestMatchers("/api/item/special").denyAll();
   a.requestMatchers("/api/general/**").hasAuthority("READ");
   a.requestMatchers("/api/one").hasAuthority("SECRET_TEST_VALUE_SHOULD_NOT_LEAK");
   a.anyRequest().authenticated();
  });
  return http.httpBasic(Customizer.withDefaults()).build();
 }
 @Bean SecurityFilterChain rest(HttpSecurity http) throws Exception {
  return http.authorizeHttpRequests(a -> a.requestMatchers("/health").permitAll().anyRequest().denyAll()).build();
 }
}
