const express = require('express');
const app = express();

// Grader jo JSON body bhejega, usko read karne ke liye yeh mandatory hai
app.use(express.json());

// Main endpoint jise platform hit karega
app.post('/charge', (req, res) => {
    try {
        const { old_price, new_price, days_remaining, days_in_actual_month, spec } = req.body;

        // 1. Basic safety check: Agar required data missing ho
        if (old_price === undefined || new_price === undefined || days_remaining === undefined || spec === undefined) {
            return res.status(400).json({ error: "Required fields are missing" });
        }

        let charge = 0;
        const price_difference = new_price - old_price;

        // 2. Platform ki Specification check
        if (spec === 'v1') {
            // v1: Hamesha 30 se divide karna hai
            charge = price_difference * (days_remaining / 30);
        } else if (spec === 'v2') {
            // v2: Actual days in month se divide karna hai
            if (!days_in_actual_month || days_in_actual_month <= 0) {
                return res.status(400).json({ error: "Invalid days_in_actual_month for v2 spec" });
            }
            charge = price_difference * (days_remaining / days_in_actual_month);
        } else {
            return res.status(400).json({ error: "Invalid spec version. Use 'v1' or 'v2'" });
        }

        // 3. Round off precision error se bachne ke liye (Tolerance limit match karne ke liye)
        // Number() parse ensure karta hai ki response text nahi, exact number format me jaye
        const finalCharge = Number(charge.toFixed(4));

        return res.json({ charge: finalCharge });

    } catch (error) {
        return res.status(500).json({ error: "Internal Server Error" });
    }
});

// Port configuration (Render/Railway cloud automatic port assign karte hain)
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Server is running successfully on port ${PORT}`);
});