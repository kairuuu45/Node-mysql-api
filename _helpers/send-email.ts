import nodemailer from 'nodemailer';
import config from '../config.json';

export default async function sendEmail({to, subject, html, text, from = config.emailFrom}: any){
    const transporter = nodemailer.createTransport(config.smtpOptions);
    await transporter.sendMail({from, to, subject, html, text});
}