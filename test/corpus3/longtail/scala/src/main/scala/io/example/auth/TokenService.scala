package io.example.auth

import java.security.{PrivateKey, PublicKey, SecureRandom}
import javax.crypto.Cipher
import javax.crypto.spec.{GCMParameterSpec, SecretKeySpec}

import pdi.jwt.{Jwt, JwtAlgorithm, JwtClaim}

import scala.util.{Failure, Success, Try}

final class TokenService(signingKey: PrivateKey, verifyKey: PublicKey, fieldKey: Array[Byte]) {

  private val Algo       = JwtAlgorithm.RS256
  private val KeyBytes   = 16
  private val rng        = new SecureRandom()

  require(fieldKey.length >= KeyBytes, "field key too short")

  def issue(subject: String, ttlSeconds: Long): String = {
    val now = System.currentTimeMillis() / 1000
    val claim = JwtClaim(subject = Some(subject), issuedAt = Some(now), expiration = Some(now + ttlSeconds))
    Jwt.encode(claim, signingKey, Algo)
  }

  def check(token: String): Option[String] =
    Jwt.decode(token, verifyKey, Seq(Algo)) match {
      case Success(claim) => claim.subject
      case Failure(err) =>
        System.err.println(s"token rejected: ${err.getMessage}")
        None
    }

  /** Encrypt a profile field before it hits the DB. */
  def protectField(plain: String): Array[Byte] = {
    val iv = new Array[Byte](12)
    rng.nextBytes(iv)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(fieldKey.take(KeyBytes), "AES"), new GCMParameterSpec(128, iv))
    iv ++ cipher.doFinal(plain.getBytes("UTF-8"))
  }
}
