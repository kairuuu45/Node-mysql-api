import config from '../config.json';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import crypto from 'crypto';
import { Op } from 'sequelize';
import sendEmail from '../_helpers/send-email';
import db from '../_helpers/db';
import Role from '../_helpers/role';

export default {
    authenticate,
    refreshToken,
    revokeToken,
    register,
    verifyEmail,
    forgotPassword,
    validateResetToken,
    resetPassword,
    getAll,
    getById,
    create,
    update,
    delete: _delete
};

// 🔐 AUTHENTICATE
async function authenticate({ email, password, ipAddress }: any) {
    const account = await db.Account.scope('withHash').findOne({ where: { email } });

    if (!account || !account.isVerified || !(await bcrypt.compare(password, account.passwordHash))) {
        throw 'Email or password is incorrect';
    }

    const jwtToken = generateJwtToken(account);
    const refreshToken = generateRefreshToken(account, ipAddress);

    await refreshToken.save();

    return {
        ...basicDetails(account),
        jwtToken,
        refreshToken: refreshToken.token
    };
}

// 🔄 REFRESH TOKEN
async function refreshToken({ token, ipAddress }: any) {
    const refreshToken = await getRefreshToken(token);
    const account = await refreshToken.getAccount();

    const newRefreshToken = generateRefreshToken(account, ipAddress);

    refreshToken.revoked = Date.now();
    refreshToken.revokedByIp = ipAddress;
    refreshToken.replacedByToken = newRefreshToken.token;

    await refreshToken.save();
    await newRefreshToken.save();

    const jwtToken = generateJwtToken(account);

    return {
        ...basicDetails(account),
        jwtToken,
        refreshToken: newRefreshToken.token
    };
}

// ❌ REVOKE TOKEN
async function revokeToken({ token, ipAddress }: any) {
    const refreshToken = await getRefreshToken(token);

    refreshToken.revoked = Date.now();
    refreshToken.revokedByIp = ipAddress;

    await refreshToken.save();
}

// 📝 REGISTER
async function register(params: any, origin: any) {
    const existingAccount = await db.Account.findOne({ where: { email: params.email } });

    if (existingAccount) {
        // Always generate a new verification token for re-registration
        existingAccount.verificationToken = randomTokenString();
        existingAccount.verified = null; // Reset verified flag so verification works
        await existingAccount.save();
        const refreshedAccount = await db.Account.findOne({ where: { email: existingAccount.email } });
        await sendVerificationEmail(refreshedAccount, origin);

        return {
            message: 'Registration successful, please check your email for verification instructions',
            verificationToken: process.env.NODE_ENV !== 'production' ? refreshedAccount.verificationToken : undefined
        };
    }

    const account = new db.Account(params);

    const isFirstAccount = (await db.Account.count()) === 0;
    account.role = isFirstAccount ? Role.Admin : Role.User;

    account.verificationToken = randomTokenString();
    account.passwordHash = await hash(params.password);

    await account.save();

    const savedAccount = await db.Account.findOne({ where: { email: account.email } });
    await sendVerificationEmail(savedAccount, origin);

    return {
        message: 'Registration successful, please check your email for verification instructions',
        verificationToken: process.env.NODE_ENV !== 'production' ? savedAccount.verificationToken : undefined
    };
}

// 📧 VERIFY EMAIL
async function verifyEmail({ token }: any) {
    if (!token) throw 'Token is required';
    
    const incomingToken = token.trim();
    console.log(`Searching for verification token: "${incomingToken}" (length: ${incomingToken.length})`);
    
    // Log all accounts and their tokens for debugging
    const allAccounts = await db.Account.findAll({ attributes: ['email', 'verificationToken', 'verified'] });
    console.log('Accounts in DB:', allAccounts.map((acc: any) => ({ 
        email: acc.email, 
        verificationToken: acc.verificationToken ? `${acc.verificationToken.substring(0, 20)}... (length: ${acc.verificationToken.length})` : null,
        verified: acc.verified 
    })));
    
    const account = await db.Account.findOne({ where: { verificationToken: incomingToken } });

    if (!account) {
        console.error(`Verification failed - Token not found in database: "${incomingToken}"`);
        throw 'Verification failed: invalid or already used token';
    }

    account.verified = Date.now();
    account.verificationToken = null;

    await account.save();
}

// 🔑 FORGOT PASSWORD
async function forgotPassword({ email }: any, origin: any) {
    const account = await db.Account.findOne({ where: { email } });

    if (!account) return;

    account.resetToken = randomTokenString();
    account.resetTokenExpires = Date.now() + 24 * 60 * 60 * 1000;

    await account.save();

    await sendPasswordResetEmail(account, origin);
}

// ✅ VALIDATE RESET TOKEN
async function validateResetToken({ token }: any) {
    const account = await db.Account.findOne({
        where: {
            resetToken: token,
            resetTokenExpires: { [Op.gt]: Date.now() }
        }
    });

    if (!account) throw 'Invalid token';

    return account;
}

// 🔁 RESET PASSWORD
async function resetPassword({ token, password }: any) {
    const account = await validateResetToken({ token });

    account.passwordHash = await hash(password);
    account.passwordReset = Date.now();
    account.resetToken = null;
    account.resetTokenExpires = null;

    await account.save();
}

// 📋 GET ALL
async function getAll() {
    const accounts = await db.Account.findAll();
    return accounts.map((x: any) => basicDetails(x));
}

// 📋 GET BY ID
async function getById(id: any) {
    const account = await getAccount(id);
    return basicDetails(account);
}

// ➕ CREATE
async function create(params: any) {
    if (await db.Account.findOne({ where: { email: params.email } })) {
        throw `Email "${params.email}" is already registered`;
    }

    const account = new db.Account(params);
    account.verified = Date.now();
    account.passwordHash = await hash(params.password);

    await account.save();

    return basicDetails(account);
}

// ✏️ UPDATE
async function update(id: any, params: any) {
    const account = await getAccount(id);

    if (
        params.email &&
        account.email !== params.email &&
        await db.Account.findOne({ where: { email: params.email } })
    ) {
        throw `Email "${params.email}" is already registered`;
    }

    if (params.password) {
        params.passwordHash = await hash(params.password);
    }

    Object.assign(account, params);
    account.updated = Date.now();

    await account.save();

    return basicDetails(account);
}

// 🗑 DELETE
async function _delete(id: any) {
    const account = await getAccount(id);
    await account.destroy();
}

// 🔍 HELPERS

async function getAccount(id: any) {
    const account = await db.Account.findByPk(id);
    if (!account) throw 'Account not found';
    return account;
}

async function getRefreshToken(token: any) {
    const refreshToken = await db.RefreshToken.findOne({ where: { token } });
    if (!refreshToken || !refreshToken.isActive) throw 'Invalid token';
    return refreshToken;
}

async function hash(password: any) {
    return await bcrypt.hash(password, 10);
}

function generateJwtToken(account: any) {
    return jwt.sign(
        { sub: account.id, id: account.id },
        config.secret,
        { expiresIn: '15m' }
    );
}

function generateRefreshToken(account: any, ipAddress: any) {
    return new db.RefreshToken({
        accountId: account.id,
        token: randomTokenString(),
        expires: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
        createdByIp: ipAddress
    });
}

function randomTokenString() {
    return crypto.randomBytes(40).toString('hex');
}

function basicDetails(account: any) {
    const { id, email, title, firstName, lastName, role, created, updated, isVerified } = account;
    return { id, email, title, firstName, lastName, role, created, updated, isVerified };
}

// 📧 EMAILS

async function sendVerificationEmail(account: any, origin: any) {
    console.log(`Sending verification token for ${account.email}: ${account.verificationToken}`);

    let message;
    let textMessage;

    if (origin) {
        const verifyUrl = `${origin}/accounts/verify-email?token=${account.verificationToken}`;
        message = `<p>Please click the link to verify your email:</p><p><a href="${verifyUrl}">${verifyUrl}</a></p><p>Or use this token:</p><p><code>${account.verificationToken}</code></p>`;
        textMessage = `Please click the link to verify your email: ${verifyUrl}\nOr use this token: ${account.verificationToken}`;
    } else {
        message = `<p>Use this token to verify your email:</p><p><code>${account.verificationToken}</code></p>`;
        textMessage = `Use this token to verify your email: ${account.verificationToken}`;
    }

    await sendEmail({
        to: account.email,
        subject: 'Verify Email',
        html: `<h4>Verify Email</h4><p>Thanks for registering with ${account.email}!</p>${message}`,
        text: `Verify Email\nThanks for registering with ${account.email}!\n${textMessage}`
    });
}

async function sendAlreadyRegisteredEmail(email: any, origin: any) {
    let message;
    let textMessage;

    if (origin) {
        message = `<p>If you forgot your password, visit <a href="${origin}/accounts/forgot-password">Forgot Password</a></p>`;
        textMessage = `If you forgot your password, visit ${origin}/accounts/forgot-password`;
    } else {
        message = `<p>Use <code>/accounts/forgot-password</code> to reset your password.</p>`;
        textMessage = `Use /accounts/forgot-password to reset your password.`;
    }

    await sendEmail({
        to: email,
        subject: 'Email Already Registered',
        html: `<h4>Email Already Registered</h4><p>${email} is already registered.</p>${message}`,
        text: `Email Already Registered\n${email} is already registered.\n${textMessage}`
    });
}

async function sendPasswordResetEmail(account: any, origin: any) {
    let message;
    let textMessage;

    if (origin) {
        const resetUrl = `${origin}/account/reset-password?token=${account.resetToken}`;
        message = `<p>Click to reset password (valid 1 day):</p><p><a href="${resetUrl}">${resetUrl}</a></p>`;
        textMessage = `Click to reset password (valid 1 day): ${resetUrl}`;
    } else {
        message = `<p>Use this token:</p><p><code>${account.resetToken}</code></p>`;
        textMessage = `Use this token: ${account.resetToken}`;
    }

    await sendEmail({
        to: account.email,
        subject: 'Reset Password',
        html: `<h4>Reset Password</h4>${message}`,
        text: `Reset Password\n${textMessage}`
    });
}