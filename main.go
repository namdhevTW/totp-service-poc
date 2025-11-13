package main

import (
	"net/http"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	// "encoding/base32"
	"fmt"
	"time"
)

func ValidatePassCode(utf8string string, passcode string) bool {
	// secret := base32.StdEncoding.EncodeToString([]byte(utf8string))
	valid, err := totp.ValidateCustom(passcode, utf8string, time.Now(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsEight,
		Algorithm: otp.AlgorithmSHA1,
	})

	if err != nil {
		panic(err)
	}
	return valid
}

func main() {

	// Expose endpoint to validate TOTP codes using ValidatePassCode function
	fmt.Println("TOTP Service is running...")

	http.HandleFunc("/validate", func(w http.ResponseWriter, r *http.Request) {
		utf8string := r.URL.Query().Get("secret")
		passcode := r.URL.Query().Get("code")

		if utf8string == "" || passcode == "" {
			http.Error(w, "Missing 'secret' or 'code' query parameters", http.StatusBadRequest)
			return
		}

		valid := ValidatePassCode(utf8string, passcode)
		if valid {
			fmt.Fprintf(w, "Valid Passcode")
		} else {
			fmt.Fprintf(w, "Invalid Passcode")
		}
	})

	http.ListenAndServe(":8400", nil)

}
