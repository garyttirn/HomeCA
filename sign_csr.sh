#########################################################################
# title: sign_csr.sh                                                    #
# author: Kari Tiirikainen                                              #
# date: 20250627                                                        #
# description: Sign a certificate signing request                       #
# usage: ./sign_csr.sh <ca_name> <reqfile>                              #
#########################################################################

#!/bin/sh

if [ "$#" -ne 2 ]
then
  echo "Usage: <ca_name> <reqfile>"
  exit 1
fi

CA=$1
CSR=$2
#FOLDER=.
FOLDER=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DOMAIN=$(openssl req -in "${CSR}" -noout -subject -nameopt sep_multiline | awk -F= '$1 ~ /^[[:space:]]*CN$/ {print $2}')

echo "Signing request for $DOMAIN"
sed -i -E "s/(^\s*fqdn\s*=\s*).*/\1$DOMAIN/" "$FOLDER/ca/$CA.cnf"
sed -i -E "s/(^\s*cn\s*=\s*).*/\1$DOMAIN/" "$FOLDER/ca/$CA.cnf"

openssl ca -config "$FOLDER/ca/$CA.cnf" -in "${CSR}" -out "$FOLDER/certs/$DOMAIN.crt"

openssl x509 -in "$FOLDER/certs/$DOMAIN.cr"t
