package org.example.userservice.services;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;
import org.example.userservice.exceptions.UserAlreadyExistsException;
import org.example.userservice.exceptions.UserNotFoundException;
import org.example.userservice.exceptions.WrongPasswordException;
import org.example.userservice.models.User;
import org.example.userservice.reposetories.UserReposetories;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import io.jsonwebtoken.security.Keys;
import javax.crypto.SecretKey;
import java.util.*;

@Service
public class AuthService {

    private final UserReposetories userReposetories;
    private final BCryptPasswordEncoder bCryptPasswordEncoder;
    private final SecretKey key = Jwts.SIG.HS256.key().build();

    public AuthService(UserReposetories userReposetories,
                       BCryptPasswordEncoder bCryptPasswordEncoder) {
        this.userReposetories = userReposetories;
        this.bCryptPasswordEncoder = bCryptPasswordEncoder;
    }

    // ---------------- SIGN UP ----------------
    public void signUp(String email, String password)
            throws UserAlreadyExistsException {

        if (userReposetories.findByEmail(email).isPresent()) {
            throw new UserAlreadyExistsException("Email already exists");
        }

        User user = new User();
        user.setEmail(email);
        user.setPassword(bCryptPasswordEncoder.encode(password));

        userReposetories.save(user);
    }

    // ---------------- LOGIN ----------------
    public String login(String email, String password)
            throws UserNotFoundException, WrongPasswordException {

        Optional<User> userOptional = userReposetories.findByEmail(email);

        if (userOptional.isEmpty()) {
            throw new UserNotFoundException(
                    "User with email " + email + " not found"
            );
        }

        User user = userOptional.get();

        if (!bCryptPasswordEncoder.matches(password, user.getPassword())) {
            throw new WrongPasswordException("Wrong password");
        }

        return createJwtToken(
                user.getId(),
                List.of("USER"),
                user.getEmail()
        );
    }

    // ---------------- TOKEN VALIDATION ----------------
    public boolean validateToken(String token) {
        try {
            Jws<Claims> claims = Jwts.parser()
                    .verifyWith(key)
                    .build()
                    .parseSignedClaims(token);

            Date expiration = claims.getPayload().getExpiration();
            return expiration.after(new Date());

        } catch (Exception e) {
            return false;
        }
    }

    // ---------------- JWT CREATION ----------------
    private String createJwtToken(Long userId,
                                  List<String> roles,
                                  String email) {

        Map<String, Object> claims = new HashMap<>();
        claims.put("userId", userId);
        claims.put("roles", roles);
        claims.put("email", email);

        Calendar calendar = Calendar.getInstance();
        calendar.add(Calendar.DAY_OF_MONTH, 30);

        return Jwts.builder()
                .claims(claims)
                .issuedAt(new Date())
                .expiration(calendar.getTime())
                .signWith(key)
                .compact();
    }
}
