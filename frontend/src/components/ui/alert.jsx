import React from 'react'

export function Alert({ variant = 'default', className = '', children, ...props }) {
  const baseClasses = 'relative w-full rounded-lg border p-4'
  const variantClasses = {
    default: 'bg-background text-foreground',
    destructive: 'border-red-500 text-red-700 bg-red-50',
    warning: 'border-yellow-500 text-yellow-700 bg-yellow-50',
    success: 'border-green-500 text-green-700 bg-green-50'
  }

  const classes = `${baseClasses} ${variantClasses[variant]} ${className}`

  return (
    <div role="alert" className={classes} {...props}>
      {children}
    </div>
  )
}

export function AlertTitle({ className = '', children, ...props }) {
  return (
    <h5 className={`mb-1 font-medium leading-none tracking-tight ${className}`} {...props}>
      {children}
    </h5>
  )
}

export function AlertDescription({ className = '', children, ...props }) {
  return (
    <div className={`text-sm leading-relaxed ${className}`} {...props}>
      {children}
    </div>
  )
} 