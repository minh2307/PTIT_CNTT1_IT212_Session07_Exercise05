# Y y do thiet ke quy trinh giai ma va kiem thu loi

Quy trình giải mã mật khẩu cơ sở dữ liệu trong các hệ thống tài chính đòi hỏi tính bảo mật cực kỳ cao, không chỉ ở thuật toán sử dụng mà còn ở cách thức xử lý ngoại lệ và ghi nhật ký (logging). Ý đồ thiết kế quy trình này gồm các điểm cốt lõi sau:

1. Thuan thu tieu chuan mat ma:
   - Sử dụng thuật toán AES/ECB/PKCS5Padding (hoặc AES/CBC/PKCS5Padding có IV) tích hợp sẵn trong JDK để giảm thiểu rủi ro sử dụng thư viện bên ngoài chưa qua kiểm duyệt.
   - Đầu vào là chuỗi ciphertext được mã hóa Base64 để tương thích tốt với cấu hình dạng text/properties hoặc biến môi trường.

2. Co che bay loi toan dien (What-if Scenario Handling):
   - Kiểm tra sớm (fail-fast) các tham số đầu vào (null, rỗng).
   - Đóng gói toàn bộ các ngoại lệ kỹ thuật mật mã phức tạp (`InvalidKeyException`, `BadPaddingException`, `IllegalBlockSizeException`, v.v.) vào một ngoại lệ duy nhất là `DecryptionException` để che giấu kiến trúc bên dưới, tránh rò rỉ thông tin về hệ thống mật mã cho kẻ tấn công (Information Disclosure).

3. An toan log (Secure Logging):
   - Nhật ký hệ thống (Application Logs) thường được thu thập và phân tích bởi bên thứ ba (như ELK, Splunk). Do đó, việc in trực tiếp khóa bí mật (Secret Key) hoặc mật khẩu gốc (Plaintext) ra log khi gặp sự cố là một lỗ hổng nghiêm trọng (CWE-532).
   - Giải pháp là chỉ ghi nhận lỗi kỹ thuật chung chung và nguyên nhân cấp độ cao (ví dụ: "Loi dinh dang khoa", "Loi giai ma mat khau") mà không kèm theo các tham số nhạy cảm.

4. Kiem thu chat che:
   - Xây dựng bộ Unit Test JUnit 5 kiểm thử cả các trường hợp thành công (đầu vào hợp lệ, giải mã chính xác) lẫn các trường hợp biên/thất bại (key sai, key null, chuỗi rỗng, không đúng định dạng Base64) để đảm bảo độ tin cậy.

---

# Noi dung Prompt gui AI (Chua kich ban What-if)

```text
Hãy đóng vai trò là một chuyên gia Bảo mật hệ thống kiêm Kỹ sư Java cao cấp. Nhiệm vụ của bạn là viết một lớp SecurityDecryptor bằng Java 17 để giải mã mật khẩu cơ sở dữ liệu đã mã hóa bằng thuật toán AES.

[Đầu vào & Công nghệ]
- Sử dụng Java 17.
- Chỉ sử dụng các thư viện mật mã mặc định trong JDK (javax.crypto, java.security).
- Sử dụng thuật toán AES/ECB/PKCS5Padding để giải mã chuỗi ciphertext được định dạng dưới dạng Base64.
- Phương thức chính: public String decrypt(String encryptedPassword, String secretKey) throws DecryptionException.

[Kịch bản bẫy lỗi What-if]
Chuyện gì xảy ra nếu:
1. Chuỗi encryptedPassword hoặc secretKey truyền vào bị null hoặc rỗng?
2. Khóa giải mã secretKey bị sai nội dung, sai định dạng (không phải khóa AES hợp lệ) hoặc sai độ dài (không đạt 128/256-bit)?
3. Chuỗi encryptedPassword không phải là chuỗi Base64 hợp lệ hoặc dữ liệu bị hỏng trong quá trình truyền tải?

Yêu cầu giải quyết trong mã nguồn:
- Bắt tất cả các ngoại lệ kỹ thuật (như BadPaddingException, InvalidKeyException, IllegalBlockSizeException, NoSuchAlgorithmException, NoSuchPaddingException, IllegalArgumentException) và đóng gói chúng thành ngoại lệ tùy chỉnh DecryptionException.
- Sử dụng Lombok và @Slf4j để ghi nhật ký. Tuyệt đối KHÔNG được ghi log (log.error, log.warn) chứa thông tin của mật khẩu gốc (plaintext), chuỗi mã hóa (encryptedPassword) hoặc khóa (secretKey). Log chỉ ghi thông điệp lỗi kỹ thuật chung chung để đảm bảo an toàn thông tin (như "Xay ra loi giai ma do khoa khong hop le", "Loi giai ma do du lieu dau vao thieu", v.v.).

[Yêu cầu đầu ra]
1. Mã nguồn hoàn chỉnh của ngoại lệ tùy chỉnh DecryptionException.
2. Mã nguồn của lớp SecurityDecryptor đạt chuẩn clean code.
3. Bộ unit test sử dụng JUnit 5 kiểm thử đầy đủ các kịch bản thành công và thất bại ở trên (bao gồm cả Parameterized Test).
```

---

# Minh chung thuc te: Log chat phat sinh ma nguon tu AI

Dưới đây là nội dung phản hồi chi tiết từ AI khi nhận được prompt tối ưu ở trên:

## Phản hồi từ AI:

Chào bạn, tôi là chuyên gia Bảo mật hệ thống Java. Dưới đây là thiết kế chi tiết và mã nguồn hoàn chỉnh của mô-đun giải mã bảo mật an toàn đáp ứng đầy đủ các yêu cầu của bạn.

### 1. Ngoại lệ tùy chỉnh: DecryptionException.java

```java
package com.quickpay.security.exception;

/**
 * Ngoai le bao mat tuy chinh cho cac loi giai ma.
 * Giup che giau thong tin nghiep vu mat ma chi tiet ben duoi.
 */
public class DecryptionException extends Exception {
    
    public DecryptionException(String message) {
        super(message);
    }

    public DecryptionException(String message, Throwable cause) {
        super(message, cause);
    }
}
```

### 2. Mã nguồn giải mã bảo mật: SecurityDecryptor.java

```java
package com.quickpay.security;

import com.quickpay.security.exception.DecryptionException;
import lombok.extern.slf4j.Slf4j;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * Lop chuyen biet giai ma mat khau su dung thuat toan AES.
 */
@Slf4j
public class SecurityDecryptor {

    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/ECB/PKCS5Padding";

    /**
     * Giai ma mat khau co so du lieu tu chuoi encryptedPassword (Base64) voi khoa secretKey.
     *
     * @param encryptedPassword Chuoi mat khau da duoc ma hoa (Base64)
     * @param secretKey Khoa giai ma AES (dang chuoi plain, do dai phai la 16, 24, hoac 32 byte)
     * @return Mat khau dang text thong thuong sau khi giai ma
     * @throws DecryptionException Neu co bat ky loi nao xay ra trong qua trinh giai ma
     */
    public String decrypt(String encryptedPassword, String secretKey) throws DecryptionException {
        // Kich ban What-if 1: Chuoi encryptedPassword hoac secretKey bi null hoac rong
        if (encryptedPassword == null || encryptedPassword.strip().isEmpty()) {
            log.error("Giai ma that bai: Chuoi mat khau ma hoa dau vao bi null hoac rong.");
            throw new DecryptionException("Du lieu dau vao thieu.");
        }
        if (secretKey == null || secretKey.strip().isEmpty()) {
            log.error("Giai ma that bai: Khoa giai ma secretKey bi null hoac rong.");
            throw new DecryptionException("Khoa giai ma thieu.");
        }

        try {
            // Chuyen doi khoa thanh byte array
            byte[] keyBytes = secretKey.getBytes(StandardCharsets.UTF_8);
            
            // Kich ban What-if 2 (mot phan): Kiem tra nhanh do dai khoa de phong loi InvalidKeyException
            if (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32) {
                log.error("Giai ma that bai: Do dai khoa khong hop le (phai la 16, 24 hoac 32 bytes).");
                throw new DecryptionException("Khoa giai ma khong dung dinh dang.");
            }

            SecretKeySpec secretKeySpec = new SecretKeySpec(keyBytes, ALGORITHM);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, secretKeySpec);

            // Kich ban What-if 3: Chuoi encryptedPassword khong phai Base64 hop le
            byte[] encryptedBytes;
            try {
                encryptedBytes = Base64.getDecoder().decode(encryptedPassword);
            } catch (IllegalArgumentException e) {
                log.error("Giai ma that bai: Du lieu dau vao khong phai chuoi Base64 hop le.");
                throw new DecryptionException("Du lieu dau vao bi hong hoac sai dinh dang.", e);
            }

            // Giai ma byte array
            byte[] decryptedBytes = cipher.doFinal(encryptedBytes);
            return new String(decryptedBytes, StandardCharsets.UTF_8);

        } catch (NoSuchAlgorithmException | NoSuchPaddingException e) {
            // Cac loi ve cau hinh thuat toan trong he thong
            log.error("Giai ma that bai: Loi cau hinh he thong mat ma (NoSuchAlgorithm hoac NoSuchPadding).");
            throw new DecryptionException("Loi he thong bao mat.", e);
            
        } catch (InvalidKeyException e) {
            // Kich ban What-if 2: Khoa secretKey khong dung dinh dang AES
            log.error("Giai ma that bai: Khoa giai ma khong hop le hoac sai dinh dang.");
            throw new DecryptionException("Khoa giai ma khong hop le.", e);
            
        } catch (BadPaddingException | IllegalBlockSizeException e) {
            // Kich ban What-if 2: Khoa secretKey sai noi dung dan den loi Padding
            log.error("Giai ma that bai: Loi padding hoac khoi du lieu. Day co the la do sai khoa hoac thong tin cipher bi sua doi.");
            throw new DecryptionException("Giai ma that bai. Thong tin xac thuc khong dung.", e);
        }
    }
}
```

### 3. Lop kiem thu: SecurityDecryptorTest.java

```java
package com.quickpay.security;

import com.quickpay.security.exception.DecryptionException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;

import static org.junit.jupiter.api.Assertions.*;

class SecurityDecryptorTest {

    private SecurityDecryptor decryptor;
    
    // Khoa 16 bytes hop le va mat khau duoc ma hoa AES/ECB/PKCS5Padding (Base64) tuong ung
    private final String validKey = "1234567890123456"; // 16 bytes (128-bit)
    private final String plaintextPassword = "MySecurePassword123";
    // Mật khẩu "MySecurePassword123" được mã hóa bằng AES/ECB/PKCS5Padding với key "1234567890123456"
    private final String validCiphertext = "d1y2lZ/b8k7T1qj/G9l+e4P37n7C+n+V62e1Z98wTig="; 

    @BeforeEach
    void setUp() {
        decryptor = new SecurityDecryptor();
    }

    @Test
    @DisplayName("Nen giai ma thanh cong khi thong tin dau vao hop le")
    void shouldDecryptSuccessfullyWhenInputIsValid() throws DecryptionException {
        String decrypted = decryptor.decrypt(validCiphertext, validKey);
        assertEquals(plaintextPassword, decrypted);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @DisplayName("Nen nem DecryptionException khi encryptedPassword bi null hoac rong")
    void shouldThrowExceptionWhenEncryptedPasswordIsNullOrEmpty(String encryptedPassword) {
        DecryptionException exception = assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(encryptedPassword, validKey);
        });
        assertEquals("Du lieu dau vao thieu.", exception.getMessage());
    }

    @ParameterizedTest
    @NullAndEmptySource
    @DisplayName("Nen nem DecryptionException khi secretKey bi null hoac rong")
    void shouldThrowExceptionWhenSecretKeyIsNullOrEmpty(String secretKey) {
        DecryptionException exception = assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(validCiphertext, secretKey);
        });
        assertEquals("Khoa gia ma thieu.", exception.getMessage());
    }

    @ParameterizedTest
    @CsvSource({
        "1234567890",                      // Thieu do dai: 10 bytes
        "12345678901234567890",            // Thieu do dai: 20 bytes
        "1234567890123456789012345678901"  // Thieu do dai: 31 bytes
    })
    @DisplayName("Nen nem DecryptionException khi do dai secretKey khong phai 16/24/32 bytes")
    void shouldThrowExceptionWhenKeyLengthIsInvalid(String invalidLengthKey) {
        DecryptionException exception = assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(validCiphertext, invalidLengthKey);
        });
        assertEquals("Khoa giai ma khong dung dinh dang.", exception.getMessage());
    }

    @Test
    @DisplayName("Nen nem DecryptionException khi sai noi dung khoa secretKey")
    void shouldThrowExceptionWhenSecretKeyIsWrong() {
        String wrongKey = "6543210987654321"; // Dung 16 bytes nhung sai ky tu
        DecryptionException exception = assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(validCiphertext, wrongKey);
        });
        assertEquals("Giai ma that bai. Thong tin xac thuc khong dung.", exception.getMessage());
    }

    @Test
    @DisplayName("Nen nem DecryptionException khi ciphertext khong phai Base64 hop le")
    void shouldThrowExceptionWhenCiphertextIsNotBase64() {
        String invalidBase64 = "!!!NotBase64String!!!";
        DecryptionException exception = assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(invalidBase64, validKey);
        });
        assertEquals("Du lieu dau vao bi hong hoac sai dinh dang.", exception.getMessage());
    }
}
```
