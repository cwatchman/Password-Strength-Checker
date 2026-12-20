#include <iostream>
#include <string>
#include <cctype>
#include <vector>
#include <unordered_set>
#include <algorithm>

using namespace std;

class PasswordStrengthChecker
{
public:
    enum StrengthLevel 
    {
        VERY_WEAK,
        WEAK,
        MODERATE,
        STRONG,
        VERY_STRONG
    };

    struct PasswordAnalysis 
    {
        StrengthLevel strength;
        int length;
        bool hasUpper = false;
        bool hasLower = false;
        bool hasDigit = false;
        bool hasSpecial = false;
        bool hasCommonPattern = false;
        bool hasRepeatingChars = false;
        bool hasConsecutiveChars = false;
    };

    StrengthLevel checkStrength(const string& password) 
    {
        PasswordAnalysis analysis = analyzePassword(password);
        int score = calculateScore(analysis);

        if (score >= 9) return VERY_STRONG;
        if (score >= 7) return STRONG;
        if (score >= 5) return MODERATE;
        if (score >= 3) return WEAK;
        return VERY_WEAK;
    }

    void printAnalysis(const string& password) {
        PasswordAnalysis analysis = analyzePassword(password);
        int score = calculateScore(analysis);

        cout << "\nPassword Analysis:\n";
        cout << "--------------------------------\n";
        cout << "Length: " << analysis.length << " characters\n";
        cout << "Contains uppercase: " << (analysis.hasUpper ? "Yes" : "No") << "\n";
        cout << "Contains lowercase: " << (analysis.hasLower ? "Yes" : "No") << "\n";
        cout << "Contains digits: " << (analysis.hasDigit ? "Yes" : "No") << "\n";
        cout << "Contains special chars: " << (analysis.hasSpecial ? "Yes" : "No") << "\n";
        cout << "Common patterns: " << (analysis.hasCommonPattern ? "Detected" : "None") << "\n";
        cout << "Repeating characters: " << (analysis.hasRepeatingChars ? "Detected" : "None") << "\n";
        cout << "Consecutive sequences: " << (analysis.hasConsecutiveChars ? "Detected" : "None") << "\n";
        cout << "--------------------------------\n";
        cout << "Strength: " << strengthToString(checkStrength(password)) << "\n";
        cout << "Score: " << score << "/10\n";
        cout << "--------------------------------\n";
        if (score < 9) {
            cout << "Suggestions:\n";
            if (analysis.length < 12) cout << "- Use at least 12 characters.\n";
            if (!analysis.hasUpper) cout << "- Add uppercase letters.\n";
            if (!analysis.hasLower) cout << "- Add lowercase letters.\n";
            if (!analysis.hasDigit) cout << "- Add digits (0-9).\n";
            if (!analysis.hasSpecial) cout << "- Add special characters (e.g., @, #, $, %).\n";
            if (analysis.hasCommonPattern) cout << "- Avoid common words or patterns.\n";
            if (analysis.hasRepeatingChars) cout << "- Avoid repeating characters.\n";
            if (analysis.hasConsecutiveChars) cout << "- Avoid sequences like 'abc' or '123'.\n";
        }
        cout << endl;
    }

private:
    PasswordAnalysis analyzePassword(const string& password)
    {
        PasswordAnalysis analysis;
        analysis.length = password.length();

        for (size_t i = 0; i < password.length(); ++i)
        {
            char c = password[i];

            if (isupper(c)) analysis.hasUpper = true;
            else if (islower(c)) analysis.hasLower = true;
            else if (isdigit(c)) analysis.hasDigit = true;
            else if (!isspace(c)) analysis.hasSpecial = true;

            if (i >= 3 &&
                password[i] == password[i-1] &&
                password[i] == password[i-2] &&
                password[i] == password[i-3]) 
            {
                analysis.hasRepeatingChars = true;
            }

            if (i >= 2 &&
                abs(password[i] - password[i-1]) == 1 &&
                abs(password[i-1] - password[i-2]) == 1)
            {
                analysis.hasConsecutiveChars = true;
            }
        }

        analysis.hasCommonPattern = checkCommonPatterns(password);
        return analysis;
    }

    bool checkCommonPatterns(const string& password) {
        static const unordered_set<string> commonPatterns = 
        {
            "123", "abc", "qwerty", "password", "admin", "welcome",
            "login", "letmein", "master", "sunshine", "monkey", "password1"
        };

        string lowerPass;
        for (char c : password) 
        {
            lowerPass += tolower(c);
        }

        for (const string& pattern : commonPatterns) 
        {
            if (lowerPass.find(pattern) != string::npos) 
            {
                return true;
            }
        }
        return false;
    }

    int calculateScore(const PasswordAnalysis& analysis) 
    {
        int score = 0;

        // Length scoring (up to 4 points)
        if (analysis.length >= 16) score += 4;
        else if (analysis.length >= 12) score += 3;
        else if (analysis.length >= 8) score += 2;
        else if (analysis.length >= 6) score += 1;

        // Character variety (up to 4 points)
        if (analysis.hasUpper) score++;
        if (analysis.hasLower) score++;
        if (analysis.hasDigit) score++;
        if (analysis.hasSpecial) score++;

        // Bonus for no bad patterns (up to 2 points)
        if (!analysis.hasCommonPattern) score++;
        if (!analysis.hasRepeatingChars) score++;
        if (!analysis.hasConsecutiveChars) score++;

        // Max score is 10
        return max(0, min(10, score));
    }

    string strengthToString(StrengthLevel level) {
        switch(level) {
            case VERY_STRONG: return "Very Strong (Excellent security)";
            case STRONG: return "Strong (Good protection)";
            case MODERATE: return "Moderate (Could be improved)";
            case WEAK: return "Weak (Vulnerable to attacks)";
            case VERY_WEAK: return "Very Weak (Immediately change)";
            default: return "Unknown";
        }
    }
};

int main() {
    PasswordStrengthChecker checker;
    string password;

    cout << "Password Strength Checker\n";
    cout << "=========================\n";
    cout << "Enter password: ";
    getline(cin, password);

    if (password.empty()) {
        cout << "Error: No password entered!\n";
        return 1;
    }

    checker.printAnalysis(password);
    return 0;
}