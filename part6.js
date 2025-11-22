const Joi = require('joi'); // For validation

app.get('/user', async (req, res) => {
    // Validate and sanitize input
    const schema = Joi.object({
        username: Joi.string().alphanum().min(3).max(30).required()
    });

    const { error, value } = schema.validate(req.query);

    if (error) {
        return res.status(400).json({ message: "Invalid username format." });
    }

    try {
        // Safe query: username is now a validated plain string
        const user = await db.collection('users').findOne({ username: value.username });
        return res.json(user);
    } catch (err) {
        return res.status(500).json({ message: "Server error." });
    }
});
