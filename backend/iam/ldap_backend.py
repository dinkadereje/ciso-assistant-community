"""
Custom LDAP Authentication Backend for CISO Assistant.

Extends django-auth-ldap to handle user creation with CISO Assistant-specific logic,
including EmailAddress setup for allauth compatibility.
"""

import structlog
from django.conf import settings
from django_auth_ldap.backend import LDAPBackend as BaseLDAPBackend, _LDAPUser
from allauth.account.models import EmailAddress

logger = structlog.get_logger(__name__)


class LDAPBackend(BaseLDAPBackend):
    """
    Custom LDAP backend that integrates with CISO Assistant's user model.
    
    This backend:
    - Creates users with proper CISO Assistant initialization
    - Sets up EmailAddress records for allauth compatibility
    - Logs authentication events for audit purposes
    """

    def authenticate(self, request=None, username=None, password=None, **kwargs):
        """
        Authenticate user via LDAP and handle CISO Assistant-specific setup.
        """
        # Allow email or username for login
        if username and "@" in username:
            # Extract username part if email is provided
            ldap_username = username.split("@")[0]
        else:
            ldap_username = username

        user = super().authenticate(request, ldap_username, password, **kwargs)

        if user is not None:
            logger.info("LDAP authentication successful", user=user.email)
            self._ensure_email_address(user)
        else:
            logger.debug("LDAP authentication failed", username=ldap_username)

        return user

    def get_or_build_user(self, username, ldap_user):
        """
        Override to customize user creation for CISO Assistant.
        Sets proper email before user is saved to avoid UNIQUE constraint issues.
        """
        from iam.models import User
        
        # Determine the email BEFORE calling super() to avoid issues
        email = self._get_email_from_ldap(username, ldap_user)
        
        # Check if user already exists by email
        try:
            existing_user = User.objects.get(email__iexact=email)
            logger.info("Found existing user by email", email=email)
            return existing_user, False
        except User.DoesNotExist:
            pass
        
        # Also check by username (in case email is the username)
        try:
            existing_user = User.objects.get(email__iexact=username)
            # Update existing user's email if it was just the username
            if "@" not in existing_user.email:
                existing_user.email = email
                existing_user.save()
                logger.info("Updated existing user email", username=username, email=email)
            return existing_user, False
        except User.DoesNotExist:
            pass
        
        # Create new user with proper email
        user, created = super().get_or_build_user(username, ldap_user)
        
        if created:
            logger.info("Created new user from LDAP", username=username)
            # Set email to the proper value
            user.email = email
            user.is_active = True
            user.save()
            logger.info("Set user email from LDAP", username=username, email=email)
        elif "@" not in user.email:
            # Fix email for existing users without proper email
            user.email = email
            user.save()
            logger.info("Fixed user email from LDAP", username=username, email=email)

        return user, created

    def _get_email_from_ldap(self, username, ldap_user):
        """
        Extract email from LDAP attributes with proper fallbacks.
        """
        if hasattr(ldap_user, "attrs"):
            # Try mail attribute first
            if ldap_user.attrs.get("mail"):
                return ldap_user.attrs.get("mail", [None])[0]
            # Fallback to userPrincipalName (common in Active Directory)
            if ldap_user.attrs.get("userPrincipalName"):
                return ldap_user.attrs.get("userPrincipalName", [None])[0]
        
        # Final fallback: construct from username and domain
        if hasattr(settings, "LDAP_EMAIL_DOMAIN") and settings.LDAP_EMAIL_DOMAIN:
            return f"{username}@{settings.LDAP_EMAIL_DOMAIN}"
        
        return f"{username}@ldap.local"

    def _ensure_email_address(self, user):
        """
        Ensure an EmailAddress record exists for the user (required by allauth).
        """
        if not user.email or "@" not in user.email:
            return

        EmailAddress.objects.get_or_create(
            user=user,
            email=user.email,
            defaults={
                "verified": True,  # LDAP users are considered verified
                "primary": True,
            },
        )
