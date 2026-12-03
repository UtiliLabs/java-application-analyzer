package fixture.ignoreunknown;
import org.springframework.context.annotation.Bean;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
class Config { @Bean WebSecurityCustomizer ignore(){return web -> web.ignoring().requestMatchers(path());} String path(){return "/same";} @Bean SecurityFilterChain chain(HttpSecurity h){return h.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();} }
