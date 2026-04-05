package org.example.userservice.controllers;

import org.example.userservice.dtos.*;
import org.example.userservice.exceptions.UserAlreadyExistsException;
import org.example.userservice.exceptions.UserNotFoundException;
import org.example.userservice.exceptions.WrongPasswordException;
import org.example.userservice.services.AuthService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    // ---------------- SIGN UP ----------------
    @PostMapping("/sign-up")
    public ResponseEntity<SignUpResponseDto> signUp(
            @RequestBody SignUpRequestDto requestDto) {

        SignUpResponseDto response = new SignUpResponseDto();

        try {
            authService.signUp(requestDto.getEmail(), requestDto.getPassword());
            response.setStatus(RequestStatus.SUCCESS);
            return ResponseEntity.status(HttpStatus.CREATED).body(response);

        } catch (UserAlreadyExistsException ex) {
            response.setStatus(RequestStatus.FAILURE);
            return ResponseEntity.status(HttpStatus.CONFLICT).body(response);
        }
    }

    // ---------------- LOGIN ----------------
    @PostMapping("/login")
    public ResponseEntity<LoginResponseDto> login(
            @RequestBody LoginRequestDto requestDto)
            throws UserNotFoundException, WrongPasswordException {

        String token = authService.login(
                requestDto.getEmail(),
                requestDto.getPassword()
        );

        LoginResponseDto response = new LoginResponseDto();
        response.setStatus(RequestStatus.SUCCESS);

        return ResponseEntity.ok()
                .header("Authorization", "Bearer " + token)
                .body(response);

    }

    // ---------------- TOKEN VALIDATION ----------------
    @GetMapping("/validate")
    public ResponseEntity<Boolean> validateToken(
            @RequestParam("token") String token) {

        boolean isValid = authService.validateToken(token);
        return ResponseEntity.ok(isValid);
    }
}
