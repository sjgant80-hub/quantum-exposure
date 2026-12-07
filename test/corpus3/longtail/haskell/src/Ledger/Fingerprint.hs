{-# LANGUAGE OverloadedStrings #-}
module Ledger.Fingerprint
  ( blockHash
  , stretchPassphrase
  ) where

import           Crypto.Hash (SHA512, hash, Digest)
import qualified Crypto.KDF.Scrypt as Scrypt
import           Data.ByteArray (convert)
import           Data.ByteString (ByteString)

-- | Hash of a serialized block, hex-able via 'show'.
blockHash :: ByteString -> Digest SHA512
blockHash = hash

-- | Turn a passphrase into a 32 byte wallet key.
stretchPassphrase :: ByteString -> ByteString -> ByteString
stretchPassphrase salt pass =
  Scrypt.generate params pass salt
  where
    params = Scrypt.Parameters
      { Scrypt.n = 32768
      , Scrypt.r = 8
      , Scrypt.p = 1
      , Scrypt.outputLength = 32
      }
