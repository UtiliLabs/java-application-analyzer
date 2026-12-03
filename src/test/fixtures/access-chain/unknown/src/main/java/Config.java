package fixture.unknown;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.http.HttpMethod;
class Config { @Bean @Order(1) SecurityFilterChain first(HttpSecurity h){return h.authorizeHttpRequests(a -> a.requestMatchers(dynamic()).permitAll().anyRequest().denyAll()).build();} @Bean SecurityFilterChain second(HttpSecurity h){return h.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();} String dynamic(){return "/same";} }
